/* .NET FileAttributes does not distinguish Unix FIFOs and sockets from files. */
#ifndef _WIN32
#include <errno.h>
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
#endif
