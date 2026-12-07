#include <csignal>
#include <iostream>
#include <string>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

#include <linux/seccomp.h>
#include <sys/prctl.h>

#include "../common/constants.h"
#include "../common/contextmanager.h"

#include "functable.h"
#include "map.h"
#include "storage.h"

using namespace std;

/// Write exactly `count` bytes from `data` to the file descriptor `fd`.
/// (One call to write() might not write everything, so we loop.)
///
/// @return true if every byte was written, false on error
bool write_bytes(int fd, const uint8_t *data, size_t count) {
  size_t done = 0;
  while (done < count) {
    ssize_t n = write(fd, data + done, count - done);
    if (n <= 0) {
      return false;
    }
    done = done + n;
  }
  return true;
}

/// Read exactly `count` bytes from the file descriptor `fd` into `data`.
/// (One call to read() might not read everything, so we loop.)
///
/// @return true if every byte was read, false on error or end-of-file
bool read_bytes(int fd, uint8_t *data, size_t count) {
  size_t done = 0;
  while (done < count) {
    ssize_t n = read(fd, data + done, count - done);
    if (n <= 0) {
      return false;
    }
    done = done + n;
  }
  return true;
}

/// Send one key/value pair through a pipe, in this format:
///   [key length][key bytes][value length][value bytes]
///
/// @return true on success, false on error
bool send_pair(int fd, const string &key, const vector<uint8_t> &val) {
  size_t key_len = key.size();
  size_t val_len = val.size();

  if (!write_bytes(fd, (const uint8_t *)&key_len, sizeof(key_len)))
    return false;
  if (!write_bytes(fd, (const uint8_t *)key.data(), key_len))
    return false;
  if (!write_bytes(fd, (const uint8_t *)&val_len, sizeof(val_len)))
    return false;
  if (!write_bytes(fd, val.data(), val_len))
    return false;
  return true;
}

/// The code that runs inside the child process.  It reads all of the
/// key/value pairs from the parent, runs map() on each one, runs reduce() on
/// all the map() results, and sends the final answer back to the parent.
///
/// @param in_fd   The pipe that the parent uses to send us key/value pairs
/// @param out_fd  The pipe that we use to send the answer to the parent
/// @param mapper  The map() function
/// @param reducer The reduce() function
///
/// @return true on success, false on error
bool child_mr(int in_fd, int out_fd, map_func mapper, reduce_func reducer) {
  // Step 1: close every file descriptor except our two pipes.  This way the
  // child cannot touch the server's sockets or files, and it does not keep
  // other threads' pipes open by accident.
  long max_fd = sysconf(_SC_OPEN_MAX);
  for (int fd = 3; fd < max_fd; fd++) {
    if (fd != in_fd && fd != out_fd) {
      close(fd);
    }
  }

  // Step 2: read every key/value pair that the parent sends us
  vector<string> keys;
  vector<vector<uint8_t>> vals;
  while (true) {
    // Read the key length.  If this fails, the parent is done sending.
    size_t key_len = 0;
    if (!read_bytes(in_fd, (uint8_t *)&key_len, sizeof(key_len))) {
      break;
    }

    // Read the key
    string key(key_len, ' ');
    if (!read_bytes(in_fd, (uint8_t *)&key[0], key_len)) {
      return false;
    }

    // Read the value length and the value
    size_t val_len = 0;
    if (!read_bytes(in_fd, (uint8_t *)&val_len, sizeof(val_len))) {
      return false;
    }
    vector<uint8_t> val(val_len);
    if (!read_bytes(in_fd, val.data(), val_len)) {
      return false;
    }

    keys.push_back(key);
    vals.push_back(val);
  }

  // Step 3: turn on the seccomp sandbox.  In "strict" mode the only system
  // calls allowed are read(), write(), exit(), and sigreturn().  If the
  // map() or reduce() code tries anything else (like opening a file), the
  // operating system kills this child process.
  if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_STRICT) != 0) {
    return false;
  }

  // Step 4: call map() on every pair and save the results
  vector<vector<uint8_t>> map_results;
  for (size_t i = 0; i < keys.size(); i++) {
    vector<uint8_t> one_result = mapper(keys[i], vals[i]);
    map_results.push_back(one_result);
  }

  // Step 5: call reduce() on all of the map() results
  vector<uint8_t> final_result = reducer(map_results);

  // Step 6: send the final result back to the parent
  return write_bytes(out_fd, final_result.data(), final_result.size());
}

/// Register a .so with the function table
///
/// @param user       The name of the user who made the request
/// @param pass       The password for the user, used to authenticate
/// @param mrname     The name to use for the registration
/// @param so         The .so file contents to register
/// @param admin_name The name of the admin user
/// @param funcs      A pointer to the function table
///
/// @return A result tuple, as described in storage.h
result_t my_register_mr(const string &user, const string &mrname,
                        const vector<uint8_t> &so,
                        const std::string &admin_name, FuncTable *funcs) {
  // Note: You can assume the user provided a valid password

  // Only the administrator is allowed to register functions
  if (user != admin_name) {
    return {false, RES_ERR_LOGIN, {}};
  }

  // Let the function table do the real work
  string message = funcs->register_mr(mrname, so);

  bool worked = (message == RES_OK);
  return {worked, message, {}};
};

/// Run a map/reduce on all the key/value tuples of the kv_store
///
/// @param user       The name of the user who made the request
/// @param mrname     The name of the map/reduce functions to use
/// @param admin_name The name of the admin user
/// @param funcs      A pointer to the function table
/// @param kv_store   A pointer to the Map holding the key/value store
///
/// @return A result tuple, as described in storage.h
result_t my_invoke_mr(const string &user, const string &mrname,
                      const std::string &admin_name, FuncTable *funcs,
                      Map<string, vector<uint8_t>> *kv_store) {
  // Note: You can assume the user provided a valid password

  // Step 1: find the map() and reduce() functions
  pair<map_func, reduce_func> functions = funcs->get_mr(mrname);
  map_func mapper = functions.first;
  reduce_func reducer = functions.second;
  if (mapper == nullptr || reducer == nullptr) {
    return {false, RES_ERR_FUNC, {}};
  }

  // If the child dies, writing to its pipe would send us SIGPIPE, which
  // would kill the whole server.  Ignore that signal; write() will just
  // return an error instead.
  signal(SIGPIPE, SIG_IGN);

  // Step 2: make two pipes.  A pipe has a read end [0] and a write end [1].
  //   to_child:   parent writes key/value pairs  -> child reads them
  //   from_child: child writes the final result  -> parent reads it
  int to_child[2];
  int from_child[2];
  if (pipe(to_child) != 0) {
    return {false, RES_ERR_SERVER, {}};
  }
  if (pipe(from_child) != 0) {
    close(to_child[0]);
    close(to_child[1]);
    return {false, RES_ERR_SERVER, {}};
  }

  // Step 3: make the child process
  pid_t pid = fork();
  if (pid < 0) {
    close(to_child[0]);
    close(to_child[1]);
    close(from_child[0]);
    close(from_child[1]);
    return {false, RES_ERR_SERVER, {}};
  }

  // ----- Code for the CHILD process -----
  if (pid == 0) {
    // The child does not use these ends of the pipes
    close(to_child[1]);
    close(from_child[0]);

    bool worked = child_mr(to_child[0], from_child[1], mapper, reducer);

    // seccomp strict mode only allows the plain exit system call, so we call
    // it directly (the normal exit() would get the child killed).
    int exit_code = 1;
    if (worked) {
      exit_code = 0;
    }
    syscall(SYS_exit, exit_code);
  }

  // ----- Code for the PARENT process -----
  // The parent does not use these ends of the pipes
  close(to_child[0]);
  close(from_child[1]);

  // Step 4: send every key/value pair to the child.  do_all_readonly() takes
  // care of the locking (2pl) for us.  The parent never runs map()/reduce().
  int pair_count = 0;
  bool send_worked = true;
  kv_store->do_all_readonly(
      [&](const string key, const vector<uint8_t> &val) {
        pair_count++;
        if (send_worked) {
          send_worked = send_pair(to_child[1], key, val);
        }
      },
      []() {});

  // Closing the write end tells the child "no more pairs are coming"
  close(to_child[1]);

  // Step 5: read the result from the child until it closes the pipe
  vector<uint8_t> result;
  uint8_t buffer[4096];
  while (true) {
    ssize_t n = read(from_child[0], buffer, sizeof(buffer));
    if (n <= 0) {
      break;
    }
    result.insert(result.end(), buffer, buffer + n);
  }
  close(from_child[0]);

  // Step 6: wait for the child to finish, and see how it ended
  int status = 0;
  if (waitpid(pid, &status, 0) < 0) {
    return {false, RES_ERR_SERVER, {}};
  }

  // If the store was empty there was nothing to map/reduce
  if (pair_count == 0) {
    return {false, RES_ERR_NO_DATA, {}};
  }

  // The child must have exited normally with code 0.  If seccomp killed it
  // (for example, because map() tried to open a file), this is false.
  bool child_ok = WIFEXITED(status) && WEXITSTATUS(status) == 0;
  if (!child_ok || !send_worked) {
    return {false, RES_ERR_SERVER, {}};
  }

  return {true, RES_OK, result};
}
