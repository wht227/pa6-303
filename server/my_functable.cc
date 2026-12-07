#include <atomic>
#include <cstdio>
#include <dlfcn.h>
#include <iostream>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include "../common/constants.h"
#include "../common/contextmanager.h"
#include "../common/err.h"
#include "../common/file.h"

#include "functable.h"
#include "functypes.h"

using namespace std;

/// registration holds everything we need to remember about one .so file that
/// was loaded into the server.
struct registration {
  void *so_handle;     // the handle returned by dlopen()
  map_func mapper;     // pointer to the map() function inside the .so
  reduce_func reducer; // pointer to the reduce() function inside the .so
};

/// func_table is a table that stores functions that have been registered with
/// our server, so that they can be invoked by clients on the key/value pairs in
/// kv_store.
class my_functable : public FuncTable {
  /// All of the registered functions, looked up by their name
  unordered_map<string, registration> loaded_funcs;

  /// A counter used to make a different file name for every .so we save.
  /// (dlopen() does not let us re-use a file name.)
  atomic<int> uid_generator;

  /// A readers/writer lock: many threads can call get_mr() at the same time,
  /// but only one thread at a time can call register_mr() or shutdown().
  shared_mutex lock;

public:
  /// Construct a function table for storing registered functions
  my_functable() {
    // Start the file-name counter at 0
    uid_generator = 0;
  }

  /// Destruct a function table
  virtual ~my_functable() {
    // Make sure every .so gets closed
    shutdown();
  }

  /// Register the map() and reduce() functions from the provided .so, and
  /// associate them with the provided name.
  ///
  /// @param mrname The name to associate with the functions
  /// @param so     The so contents from which to find the functions
  ///
  /// @return a status message
  virtual std::string register_mr(const std::string &mrname,
                                  const std::vector<uint8_t> &so) {
    // We are going to change the table, so we need the "writer" lock
    unique_lock<shared_mutex> writer_lock(lock);

    // Step 1: the name must not already be used
    if (loaded_funcs.count(mrname) > 0) {
      return RES_ERR_FUNC;
    }

    // Step 2: make a unique file name, like "./codecache_0.so"
    int my_id = uid_generator++;
    string file_name = SO_PREFIX + "_" + to_string(my_id) + ".so";

    // Step 3: dlopen() can only load from a file, so save the bytes to a file
    bool saved = write_file(file_name, so, 0);
    if (saved == false) {
      return RES_ERR_SERVER;
    }

    // Step 4: load the .so file into the server
    void *handle = dlopen(file_name.c_str(), RTLD_NOW);

    // The file is now loaded in memory, so we don't need it on disk anymore
    remove(file_name.c_str());

    if (handle == nullptr) {
      cerr << "dlopen() failed: " << dlerror() << endl;
      return RES_ERR_SO;
    }

    // Step 5: find the map() and reduce() functions inside the .so
    void *map_ptr = dlsym(handle, MAP_FUNC_NAME.c_str());
    void *reduce_ptr = dlsym(handle, REDUCE_FUNC_NAME.c_str());

    // If either one is missing, this .so is no good
    if (map_ptr == nullptr || reduce_ptr == nullptr) {
      dlclose(handle);
      return RES_ERR_SO;
    }

    // Step 6: save everything in the table
    registration reg;
    reg.so_handle = handle;
    reg.mapper = (map_func)map_ptr;
    reg.reducer = (reduce_func)reduce_ptr;
    loaded_funcs[mrname] = reg;

    return RES_OK;
  }

  /// Get the (already-registered) map() and reduce() functions associated with
  /// a name.
  ///
  /// @param name The name with which the functions were mapped
  ///
  /// @return A pair of function pointers, or {nullptr, nullptr} on error
  virtual std::pair<map_func, reduce_func> get_mr(const std::string &mrname) {
    // We only read the table, so the "reader" lock is enough
    shared_lock<shared_mutex> reader_lock(lock);

    // Look for the name
    auto it = loaded_funcs.find(mrname);
    if (it == loaded_funcs.end()) {
      // Not found
      return {nullptr, nullptr};
    }

    // Found it: give back the two function pointers
    registration reg = it->second;
    return {reg.mapper, reg.reducer};
  }

  /// When the function table shuts down, we need to de-register all the .so
  /// files that were loaded.
  virtual void shutdown() {
    // We are going to change the table, so we need the "writer" lock
    unique_lock<shared_mutex> writer_lock(lock);

    // Close every .so that we opened
    for (auto &entry : loaded_funcs) {
      dlclose(entry.second.so_handle);
    }

    // Empty the table, so nothing gets closed twice
    loaded_funcs.clear();
  }
};

/// Create a FuncTable
FuncTable *functable_factory() { return new my_functable(); };
