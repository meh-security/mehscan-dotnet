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
int mehscan_open_journal(const char *path, int write, int create) {
    int flags = (write ? O_RDWR | O_APPEND : O_RDONLY) | (create ? O_CREAT : 0);
    int fd = open(path, flags | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0600);
    if (fd < 0) return -1;
    struct stat info;
    if (fstat(fd, &info) == 0 && S_ISREG(info.st_mode)) return fd;
    close(fd);
    return -1;
}
int mehscan_open_lock(const char *path) {
    return mehscan_open_journal(path, 1, 1);
}
int mehscan_sync_directory(const char *path) {
    int fd = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) return -1;
    int result = fsync(fd);
    close(fd);
    return result;
}
#endif

/* Compare open files, including hard links and alternate path spellings. */
#ifdef _WIN32
#include <windows.h>
int mehscan_same_file(HANDLE left, HANDLE right) {
    BY_HANDLE_FILE_INFORMATION a, b;
    if (!GetFileInformationByHandle(left, &a) || !GetFileInformationByHandle(right, &b))
        return -1;
    return a.dwVolumeSerialNumber == b.dwVolumeSerialNumber &&
           a.nFileIndexHigh == b.nFileIndexHigh && a.nFileIndexLow == b.nFileIndexLow;
}
#else
#include <stdint.h>
int mehscan_same_file(intptr_t left, intptr_t right) {
    struct stat a, b;
    if (fstat((int)left, &a) || fstat((int)right, &b)) return -1;
    return a.st_dev == b.st_dev && a.st_ino == b.st_ino;
}
#endif
