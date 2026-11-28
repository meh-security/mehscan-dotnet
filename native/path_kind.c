/* .NET FileAttributes does not distinguish Unix FIFOs and sockets from files. */
#ifndef _WIN32
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>

int mehscan_path_kind(const char *path) {
    struct stat info;
    if (lstat(path, &info) < 0)
        return errno == ENOENT || errno == ENOTDIR ? 0 : -1;
    if (S_ISREG(info.st_mode)) return 1;
    if (S_ISDIR(info.st_mode)) return 2;
    if (S_ISLNK(info.st_mode)) return 3;
    return 4;
}
// Let flock wait on an unshared descriptor. A .NET FileStream can acquire a
// nonblocking shared flock during open, before the exclusive wait begins.
int mehscan_open_lock(const char *path) {
    int fd = open(path, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return -1;
    struct stat info;
    if (fstat(fd, &info) == 0 && S_ISREG(info.st_mode)) return fd;
    close(fd);
    return -1;
}
#endif
