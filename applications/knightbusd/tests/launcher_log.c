/* Test the real launcher sink as an ordinary account, without installing it. */
#include "../src/launcher_log.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/wait.h>

enum { TEST_LIMIT = 64, BLOCK_BYTES = 32, BLOCK_COUNT = 10, OTHER_FILE_BYTES = 9 * 1024 * 1024 };
static off_t size(int directory, const char *name) {
    struct stat info;
    assert(fstatat(directory, name, &info, AT_SYMLINK_NOFOLLOW) == 0);
    return info.st_size;
}
int main(int argc, char **argv) {
    assert(argc == 2);
    uid_t owner = geteuid();
    int directory = log_directory(argv[1], owner);
    assert(directory >= 0);
    char block[BLOCK_BYTES];
    for (unsigned i = 0; i < BLOCK_COUNT; ++i) {
        memset(block, 'A' + (int)i, sizeof(block));
        assert(log_append(directory, owner, TEST_LIMIT, block, sizeof(block)));
    }
    assert(size(directory, LOG_ACTIVE) == TEST_LIMIT);
    assert(size(directory, LOG_PREVIOUS) == TEST_LIMIT);
    int file = openat(directory, LOG_ACTIVE, O_RDONLY);
    char latest[TEST_LIMIT];
    assert(read(file, latest, sizeof(latest)) == sizeof(latest));
    assert(latest[0] == 'I' && latest[TEST_LIMIT - 1] == 'J');
    close(file);
    close(directory);
    directory = log_directory(argv[1], owner);
    assert(log_append(directory, owner, TEST_LIMIT, "restart", strlen("restart")));
    assert(size(directory, LOG_ACTIVE) == (off_t)strlen("restart"));
    assert(size(directory, LOG_PREVIOUS) == TEST_LIMIT);

    int lock = openat(directory, LOG_LOCK, O_RDWR);
    assert(lock >= 0 && flock(lock, LOCK_EX | LOCK_NB) == 0);
    assert(!log_append(directory, owner, TEST_LIMIT, "dropped", strlen("dropped")));
    close(lock);
    assert(log_append(directory, owner, TEST_LIMIT, "recovered", strlen("recovered")));

    file = openat(directory, "victim", O_WRONLY | O_CREAT | O_EXCL, LOG_PRIVATE_MODE);
    assert(file >= 0 && write(file, "untouched", strlen("untouched")) == (ssize_t)strlen("untouched"));
    close(file);
    assert(unlinkat(directory, LOG_ACTIVE, 0) == 0);
    assert(symlinkat("victim", directory, LOG_ACTIVE) == 0);
    assert(!log_append(directory, owner, TEST_LIMIT, "bad", strlen("bad")));
    assert(unlinkat(directory, LOG_ACTIVE, 0) == 0);
    assert(linkat(directory, "victim", directory, LOG_ACTIVE, 0) == 0);
    assert(!log_append(directory, owner, TEST_LIMIT, "bad", strlen("bad")));
    assert(size(directory, "victim") == (off_t)strlen("untouched"));
    assert(unlinkat(directory, LOG_ACTIVE, 0) == 0);

    struct rlimit before, after;
    assert(getrlimit(RLIMIT_FSIZE, &before) == 0);
    int writer = log_start(argv[1], owner, TEST_LIMIT);
    assert(writer >= 0);
    for (unsigned i = 0; i < BLOCK_COUNT; ++i) assert(write(writer, block, sizeof(block)) == sizeof(block));
    close(writer);
    int status;
    assert(waitpid(-1, &status, 0) > 0 && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    assert(getrlimit(RLIMIT_FSIZE, &after) == 0);
    assert(before.rlim_cur == after.rlim_cur && before.rlim_max == after.rlim_max);
    assert(size(directory, LOG_ACTIVE) <= TEST_LIMIT && size(directory, LOG_PREVIOUS) <= TEST_LIMIT);
    file = openat(directory, "unrelated", O_WRONLY | O_CREAT | O_EXCL, LOG_PRIVATE_MODE);
    assert(file >= 0 && ftruncate(file, OTHER_FILE_BYTES) == 0);
    close(file);
    close(directory);
    puts("launcher log retention, recovery, isolation and pipe checks passed");
    return 0;
}
