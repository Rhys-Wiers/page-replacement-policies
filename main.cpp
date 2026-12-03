#include <cstdio>
#include <iostream>
#include <unordered_set>
#include <unordered_map>
#include <queue>
#include <list>
#include <string_view>
#include <string>
#include <optional>
#include <cstdint>
#include <vector>
#include <sys/ptrace.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>

pid_t spawn_child(char *child_args[]) {
  pid_t ch_pid = fork();
  if (ch_pid == -1) {
    perror("fork");
    return -1;
  }

  if (ch_pid == 0) {
    // Tell parent to trace this process (pid/addr/data are ignored for
    // PTRACE_TRACEME)
    ptrace(PTRACE_TRACEME, 0, nullptr, nullptr);

    raise(SIGSTOP); // Stop myself so the parent can attach/sync

    execvp(child_args[0], child_args);

    perror("execvp failed");
    _exit(1);
  }

  int status = 0;

  waitpid(ch_pid, &status, 0);
  ptrace(PTRACE_CONT, ch_pid, nullptr, nullptr);
  waitpid(ch_pid, &status, 0);

  return ch_pid;
}

std::optional<uint64_t> next_address(pid_t ch_pid) {
  if (ptrace(PTRACE_SINGLESTEP, ch_pid, nullptr, nullptr) == -1)
    return std::nullopt;

  int status = 0;
  pid_t who = waitpid(ch_pid, &status, 0);

  if (who == -1 || WIFEXITED(status) || WIFSIGNALED(status)) {
    return std::nullopt;
  }

  if (WIFSTOPPED(status)) {
    user_regs_struct regs{};
    if (ptrace(PTRACE_GETREGS, ch_pid, nullptr, &regs) == -1) {
      return std::nullopt;
    }
    return (regs.rip);
  }

  return std::nullopt;
}

void sim_fifo(pid_t ch_pid, int num_pgs, bool verbose = false,
              bool quiet = false) {
  std::unordered_set<uint64_t> in_memory;
  std::queue<uint64_t> queue;
  uint64_t page_faults = 0;
  uint64_t mem_refs = 0;

  while (auto rip = next_address(ch_pid)) {
    uint64_t page = *rip >> PAGE_SHIFT;
    ++mem_refs;

    if (in_memory.count(page)) {
      if (verbose && !quiet) {
        std::cout << "[" << mem_refs << "/" << page_faults << "] At: " << *rip
                  << '\n';
      }
      continue;
    }

    ++page_faults;
    std::optional<uint64_t> removed = std::nullopt;

    if (in_memory.size() == num_pgs) {
      uint64_t oldest = queue.front();
      queue.pop();
      in_memory.erase(oldest);
      removed = oldest;
    }

    in_memory.insert(page);
    queue.push(page);

    if (!quiet) {
      std::cout << "[" << mem_refs << "/" << page_faults << "] At: " << *rip
                << " Page: " << page << '\n';
    } else {
      std::cout << "Page Fault #" << page_faults << " at " << page << '\n';
    }
  }

  double fault_rate =
      mem_refs > 0 ? static_cast<double>(page_faults) / mem_refs : 0.0;

  std::cout << "Page Allocation: " << in_memory.size()
            << ", RefCount: " << mem_refs << ", Page Faults: " << page_faults
            << " (" << (100 * fault_rate) << "%)\n";
}

void sim_lru(pid_t ch_pid, int num_pgs, bool verbose = false,
             bool quiet = false) {
  std::unordered_map<uint64_t, std::list<uint64_t>::iterator> in_memory;
  std::list<uint64_t> list;
  uint64_t page_faults = 0;
  uint64_t mem_refs = 0;

  while (auto rip = next_address(ch_pid)) {
    uint64_t page = *rip >> PAGE_SHIFT;
    ++mem_refs;

    auto it = in_memory.find(page);
    if (it != in_memory.end()) {
      list.splice(list.begin(), list, it->second);

      if (verbose && !quiet) {
        std::cout << "[" << mem_refs << "/" << page_faults << "] At: " << *rip
                  << '\n';
      }
      continue;
    }

    ++page_faults;
    std::optional<uint64_t> removed = std::nullopt;

    if (in_memory.size() == num_pgs) {
      uint64_t oldest = list.back();
      list.pop_back();
      in_memory.erase(oldest);
      removed = oldest;
    }

    list.push_front(page);
    in_memory[page] = list.begin();

    if (!quiet) {
      std::cout << "[" << mem_refs << "/" << page_faults << "] At: " << *rip
                << " Page: " << page << '\n';
    } else {
      std::cout << "Page Fault #" << page_faults << " at " << page << '\n';
    }
  }

  double fault_rate =
      mem_refs > 0 ? static_cast<double>(page_faults) / mem_refs : 0.0;

  std::cout << "Page Allocation: " << in_memory.size()
            << ", RefCount: " << mem_refs << ", Page Faults: " << page_faults
            << " (" << (100 * fault_rate) << "%)\n";
}

void sim_lfu(pid_t ch_pid, int num_pgs, bool verbose = false,
             bool quiet = false) {
  std::unordered_map<uint64_t, uint64_t> in_memory;
  uint64_t page_faults = 0;
  uint64_t mem_refs = 0;

  while (auto rip = next_address(ch_pid)) {
    uint64_t page = *rip >> PAGE_SHIFT;
    ++mem_refs;

    auto it = in_memory.find(page);
    if (it != in_memory.end()) {
      ++it->second;

      if (verbose && !quiet) {
        std::cout << "[" << mem_refs << "/" << page_faults << "] At: " << *rip
                  << '\n';
      }
      continue;
    }

    ++page_faults;

    if (in_memory.size() == num_pgs) {
      auto least_it = in_memory.begin();
      for (auto cur = in_memory.begin(); cur != in_memory.end(); ++cur) {
        if (cur->second < least_it->second) {
          least_it = cur;
        }
      }
      in_memory.erase(least_it);
    }

    in_memory[page] = 1;

    if (!quiet) {
      std::cout << "[" << mem_refs << "/" << page_faults << "] At: " << *rip
                << " Page: " << page << '\n';
    } else {
      std::cout << "Page Fault #" << page_faults << " at " << page << '\n';
    }
  }

  double fault_rate =
      mem_refs > 0 ? static_cast<double>(page_faults) / mem_refs : 0.0;

  std::cout << "Page Allocation: " << in_memory.size()
            << ", RefCount: " << mem_refs << ", Page Faults: " << page_faults
            << " (" << (100 * fault_rate) << "%)\n";
}

void sim_clock(pid_t ch_pid, int num_pgs, bool verbose = false,
               bool quiet = false) {
  std::vector<uint64_t> pgs;
  std::vector<bool> ref_bit;
  std::unordered_map<uint64_t, size_t> page_to_slot;
  size_t hand = 0;

  uint64_t page_faults = 0;
  uint64_t mem_refs = 0;

  while (auto rip = next_address(ch_pid)) {
    uint64_t page = *rip >> PAGE_SHIFT;
    ++mem_refs;

    auto it = page_to_slot.find(page);
    if (it != page_to_slot.end()) {
      ref_bit[it->second] = true;

      if (verbose && !quiet) {
        std::cout << "[" << mem_refs << "/" << page_faults << "] At: " << *rip
                  << '\n';
      }
      continue;
    }

    ++page_faults;
    std::optional<uint64_t> removed = std::nullopt;

    if (pgs.size() < num_pgs) {
      size_t slot = pgs.size();
      pgs.push_back(page);
      ref_bit.push_back(true);
      page_to_slot[page] = slot;
    } else {
      while (ref_bit[hand]) {
        ref_bit[hand] = false;
        hand = (hand + 1) % num_pgs;
      }

      uint64_t removed = pgs[hand];
      page_to_slot.erase(removed);

      pgs[hand] = page;
      ref_bit[hand] = true;
      page_to_slot[page] = hand;

      hand = (hand + 1) % num_pgs;
    }

    if (!quiet) {
      std::cout << "[" << mem_refs << "/" << page_faults << "] At: " << *rip
                << " Page: " << page << '\n';
    } else {
      std::cout << "Page Fault #" << page_faults << " at " << page << '\n';
    }
  }

  double fault_rate =
      mem_refs > 0 ? static_cast<double>(page_faults) / mem_refs : 0.0;

  std::cout << "Page Allocation: " << pgs.size() << ", RefCount: " << mem_refs
            << ", Page Faults: " << page_faults << " (" << (100 * fault_rate)
            << "%)\n";
}

int main(int argc, char *argv[]) {
  if (argc < 2) {
    std::cerr << "Missing arguments.\n";
    return 1;
  }

  std::unordered_set<std::string_view> options = {"-p", "-n", "-v", "-q"};
  std::unordered_set<std::string_view> algs = {"fifo", "lru", "lfu", "clock"};

  bool v = false;
  bool q = false;
  bool p_prev = false;
  bool n_prev = false;
  std::string alg = "fifo";
  int num_pgs = 10;
  std::vector<char *> child_args;

  for (int i = 1; i < argc; ++i) {
    std::string arg = argv[i];

    if (p_prev) {
      if (!algs.count(arg)) {
        std::cerr << "Invalid algorithm" << arg << '\n';
        return 1;
      }
      alg = arg;
      p_prev = false;
    } else if (n_prev) {
      num_pgs = std::stoi(arg);
      if (num_pgs <= 0) {
        std::cerr << "Invalid size" << arg << '\n';
        return 1;
      }
      n_prev = false;
    } else if (options.count(arg)) {
      if (arg == "-v")
        v = true;
      else if (arg == "-q")
        q = true;
      else if (arg == "-p")
        p_prev = true;
      else if (arg == "-n")
        n_prev = true;
    } else {
      for (int j = i; j < argc; ++j) {
        child_args.push_back(argv[j]);
      }
      break;
    }
  }

  if (p_prev || n_prev) {
    std::cerr << "Missing value for option.\n";
    return 1;
  }
  if (child_args.empty()) {
    std::cerr << "Missing target executable/command.\n";
    return 1;
  }

  child_args.push_back(nullptr);

  pid_t ch_pid = spawn_child(child_args.data());
  if (ch_pid == -1) {
    return 1;
  }

  if (alg == "fifo") {
    sim_fifo(ch_pid, num_pgs, v, q);
  } else if (alg == "lru") {
    sim_lru(ch_pid, num_pgs, v, q);
  } else if (alg == "lfu") {
    sim_lfu(ch_pid, num_pgs, v, q);
  } else if (alg == "clock") {
    sim_clock(ch_pid, num_pgs, v, q);
  }

  return 0;
}

int temp(int argc, char *argv[]) {
  pid_t ch_pid = fork();

  if (ch_pid == 0) {
    // Tell parent to trace this process (pid/addr/data are ignored for
    // PTRACE_TRACEME)
    ptrace(PTRACE_TRACEME, 0, nullptr, nullptr);

    raise(SIGSTOP); // Stop myself so the parent can attach/sync

    char *args[] = {(char *)"./short-loop", nullptr};

    execvp(args[0], args);

    perror("execvp failed");

    return 1;
  } else {
    user_regs_struct regs{};
    int status = 0;

    // Wait for the child's initial SIGSTOP
    waitpid(ch_pid, &status, 0);

    // 2. Let the child run through raise() and execvp() until execve's
    // SIGTRAP at _start
    ptrace(PTRACE_CONT, ch_pid, nullptr, nullptr);
    waitpid(ch_pid, &status, 0);

    // Start single-stepping instructions
    ptrace(PTRACE_SINGLESTEP, ch_pid, nullptr, nullptr);

    while (true) {
      pid_t who = waitpid(ch_pid, &status, 0);

      // Exit loop if waitpid fails or if the child process has terminated
      if (who == -1 || WIFEXITED(status) || WIFSIGNALED(status)) {
        break;
      }

      // Only read registers if the child stopped on a signal (e.g., SIGTRAP)
      if (WIFSTOPPED(status)) {
        if (ptrace(PTRACE_GETREGS, ch_pid, nullptr, &regs) == -1) {
          perror("PTRACE_GETREGS");
          break;
        }

        std::printf("RIP: 0x%llx\n", regs.rip);
        std::printf("PAGE NUM: %llu\n", (regs.rip >> PAGE_SHIFT));
      }

      // Advance by one CPU instruction
      ptrace(PTRACE_SINGLESTEP, ch_pid, nullptr, nullptr);
    }
  }
  return 0;
}
