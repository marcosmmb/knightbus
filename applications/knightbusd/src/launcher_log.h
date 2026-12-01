/* Bounded log sink shared by the launcher and its ordinary native regression. */
#ifndef KNIGHTBUS_LAUNCHER_LOG_H
#define KNIGHTBUS_LAUNCHER_LOG_H
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>

#define LOG_ACTIVE "service.log"
#define LOG_PREVIOUS "service.log.1"
#define LOG_LOCK ".service-log.lock"
#define LOG_PRIVATE_MODE 0600
#define LOG_NON_OWNER_ACCESS 0077
#define LOG_NON_OWNER_WRITE 0022
#define LOG_BUFFER_BYTES 8192
#define LOG_REPORT_INTERVAL_SECONDS 60

static bool log_private_file(int fd, uid_t owner) {
    struct stat info;
    return fd >= 0 && fstat(fd, &info) == 0 && S_ISREG(info.st_mode)
        && info.st_uid == owner && !(info.st_mode & LOG_NON_OWNER_ACCESS)
        && info.st_nlink == 1;
}

static int log_directory(const char *path, uid_t owner) {
    int directory = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    struct stat info;
    if (directory < 0) return -1;
    if (fstat(directory, &info) || !S_ISDIR(info.st_mode) || info.st_uid != owner
        || (info.st_mode & LOG_NON_OWNER_WRITE)) {
        close(directory);
        return -1;
    }
    return directory;
}

/* Nonblocking coordination: another logger never prevents draining the pipe.
 * Keep the lock record in place across rotation and process exit. */
static bool log_append(int directory, uid_t owner, size_t limit,
                       const char *bytes, size_t count) {
    if (!limit) return false;
    int lock = openat(directory, LOG_LOCK, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, LOG_PRIVATE_MODE);
    if (!log_private_file(lock, owner) || flock(lock, LOCK_EX | LOCK_NB)) {
        if (lock >= 0) close(lock);
        return false;
    }
    bool ok = true;
    while (count) {
        int file = openat(directory, LOG_ACTIVE, O_WRONLY | O_APPEND | O_CREAT | O_NOFOLLOW | O_CLOEXEC, LOG_PRIVATE_MODE);
        struct stat info;
        if (!log_private_file(file, owner) || fstat(file, &info) || info.st_size < 0) {
            if (file >= 0) close(file);
            ok = false;
            break;
        }
        if ((uintmax_t)info.st_size >= limit) {
            /* Bound oversized legacy logs before retaining them as the backup. */
            if (((uintmax_t)info.st_size > limit && ftruncate(file, (off_t)limit))
                || renameat(directory, LOG_ACTIVE, directory, LOG_PREVIOUS)) {
                close(file);
                ok = false;
                break;
            }
            close(file);
            continue;
        }
        size_t available = limit - (size_t)info.st_size;
        size_t length = count < available ? count : available;
        ssize_t written = write(file, bytes, length);
        int failure = errno;
        close(file);
        if (written < 0 && failure == EINTR) continue;
        if (written <= 0) { ok = false; break; }
        bytes += (size_t)written;
        count -= (size_t)written;
    }
    flock(lock, LOCK_UN);
    close(lock);
    return ok;
}

static void log_drain(int input, int directory, uid_t owner, size_t limit) {
    char bytes[LOG_BUFFER_BYTES];
    uint64_t dropped = 0;
    time_t reported = 0;
    bool pending_report = false;
    while (true) {
        ssize_t count = read(input, bytes, sizeof(bytes));
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) break;
        if (!log_append(directory, owner, limit, bytes, (size_t)count)) {
            uint64_t amount = (uint64_t)count;
            dropped = UINT64_MAX - dropped < amount ? UINT64_MAX : dropped + amount;
            pending_report = true;
        }
        struct timespec now;
        if (pending_report && clock_gettime(CLOCK_MONOTONIC, &now) == 0
            && (!reported || now.tv_sec - reported >= LOG_REPORT_INTERVAL_SECONDS)) {
            /* Independent OS channel; never recursively write to the full log. */
            syslog(LOG_WARNING, "KnightBus service log unavailable; dropped up to %llu bytes",
                   (unsigned long long)dropped);
            reported = now.tv_sec;
            pending_report = false;
        }
    }
    if (pending_report) syslog(LOG_WARNING, "KnightBus service log closed; dropped up to %llu bytes",
                              (unsigned long long)dropped);
    close(input);
    close(directory);
}

/* Fork only before exec, in this single-threaded launcher. The daemon inherits
 * a pipe, never a process-wide regular-file size limit. */
static int log_start(const char *path, uid_t owner, size_t limit) {
    int directory = log_directory(path, owner);
    if (directory < 0) return -1;
    int channel[2];
    if (pipe(channel)) { close(directory); return -1; }
    if (fcntl(channel[0], F_SETFD, FD_CLOEXEC) || fcntl(channel[1], F_SETFD, FD_CLOEXEC)) {
        close(channel[0]); close(channel[1]); close(directory); return -1;
    }
    pid_t child = fork();
    if (child == 0) {
        close(channel[1]);
        openlog("knightbus", LOG_PID, LOG_DAEMON);
        log_drain(channel[0], directory, owner, limit);
        _exit(0);
    }
    close(channel[0]);
    close(directory);
    if (child < 0) { close(channel[1]); return -1; }
    return channel[1];
}
#endif
