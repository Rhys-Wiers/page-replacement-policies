#include <cstdio>
#include <iostream>
#include <sys/ptrace.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>

int main(int argc, char *argv[]) {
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

    // 2. Let the child run through raise() and execvp() until execve's SIGTRAP
    // at _start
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
