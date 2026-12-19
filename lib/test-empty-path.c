#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

int main(void)
{
    struct stat st;
    int errors = 0;

    int fd = open("target", O_RDONLY);
    if (fd < 0) {
        perror("open target");
        return 1;
    }
    if (fstatat(fd, "", &st, AT_EMPTY_PATH) != 0) {
        perror("fstatat with AT_EMPTY_PATH");
        errors++;
    } else if (!S_ISREG(st.st_mode) || st.st_size != 5) {
        fprintf(stderr, "fstatat returned the wrong file\n");
        errors++;
    }
    if (fstatat(fd, "", &st, 0) != -1 || errno != ENOENT) {
        fprintf(stderr, "fstatat without AT_EMPTY_PATH must reject an empty pathname\n");
        errors++;
    }
    close(fd);

    fd = open("link", O_PATH | O_NOFOLLOW);
    if (fd < 0) {
        perror("open link");
        return 1;
    }
    char buf[16];
    ssize_t n = readlinkat(fd, "", buf, sizeof buf);
    if (n < 0) {
        perror("readlinkat with empty path");
        errors++;
    } else if (n != 6 || memcmp(buf, "target", 6) != 0) {
        fprintf(stderr, "readlinkat returned the wrong target\n");
        errors++;
    }
    close(fd);

    fd = open(".", O_RDONLY | O_DIRECTORY);
    if (fd < 0) {
        perror("open cwd");
        return 1;
    }
    if (fstatat(fd, "target", &st, 0) != 0 || !S_ISREG(st.st_mode) || st.st_size != 5) {
        fprintf(stderr, "fstatat must still accept a nonempty relative pathname\n");
        errors++;
    }
    close(fd);
    return errors != 0;
}
