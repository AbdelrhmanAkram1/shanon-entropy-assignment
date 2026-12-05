#include "detector.h"

#include <dirent.h>
#include <fcntl.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#define SAMPLE_SIZE ((size_t)1024 * 1024)   /* 1 MiB */

double shannon_entropy(const uint8_t *buf, size_t len)
{
    if (buf == NULL || len == 0)
        return 0.0;

    size_t count[256] = {0};
    for (size_t i = 0; i < len; i++)
        count[buf[i]]++;

    double h = 0.0;
    for (int b = 0; b < 256; b++) {
        if (count[b] == 0)
            continue;                       /* log2(0) is undefined */
        double p = (double)count[b] / (double)len;
        h -= p * log2(p);
    }
    return h;
}

/* Entropy of the first 1 MiB of a regular file. 0 on success, -1 on error. */
static int file_entropy(const char *path, double *out, size_t *len)
{
    if (path == NULL)
        return -1;

    /* O_NOFOLLOW rejects symlinks; O_NONBLOCK avoids hanging on a FIFO. */
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0)
        return -1;

    /* Check the file we actually opened, not the path again. */
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -1;
    }

    uint8_t *buf = malloc(SAMPLE_SIZE);
    if (buf == NULL) {
        close(fd);
        return -1;
    }

    size_t total = 0;
    while (total < SAMPLE_SIZE) {
        ssize_t n = read(fd, buf + total, SAMPLE_SIZE - total);
        if (n < 0) {
            free(buf);
            close(fd);
            return -1;
        }
        if (n == 0)
            break;                          /* end of file */
        total += (size_t)n;
    }

    *out = shannon_entropy(buf, total);
    *len = total;
    free(buf);
    close(fd);
    return 0;
}

int looks_encrypted(const char *path, double threshold)
{
    double h;
    size_t len;

    if (file_entropy(path, &h, &len) != 0)
        return -1;
    if (len == 0)
        return 0;       /* an empty file is never flagged */
    return h >= threshold ? 1 : 0;
}

/* Returns a malloc'd "dir/name", or NULL if out of memory. */
static char *join_path(const char *dir, const char *name)
{
    size_t dlen = strlen(dir);
    const char *sep = (dlen > 0 && dir[dlen - 1] == '/') ? "" : "/";
    size_t size = dlen + strlen(sep) + strlen(name) + 1;
    char *path = malloc(size);
    if (path != NULL)
        snprintf(path, size, "%s%s%s", dir, sep, name);
    return path;
}

size_t scan_dir(const char *dir, double threshold,
                char **flagged, size_t max)
{
    if (dir == NULL || flagged == NULL || max == 0)
        return 0;

    DIR *d = opendir(dir);
    if (d == NULL)
        return 0;

    size_t n = 0;
    struct dirent *e;
    while (n < max && (e = readdir(d)) != NULL) {
        char *path = join_path(dir, e->d_name);
        if (path == NULL)
            break;
        /* Directories (including . and ..) and symlinks return -1. */
        if (looks_encrypted(path, threshold) == 1)
            flagged[n++] = path;            /* caller frees it */
        else
            free(path);
    }

    closedir(d);
    return n;
}

/* ---------------- Bonus: sudden low -> high entropy burst ---------------- */

#define LOW_ENTROPY   6.0
#define HIGH_ENTROPY  7.5
#define MAX_TRACKED   1024

struct tracked {
    char  *path;
    time_t last_low;    /* last time seen with low entropy, 0 if none */
    time_t jumped_at;   /* time of the last low -> high jump, 0 if none */
};

struct watcher {
    struct tracked files[MAX_TRACKED];
    size_t count;
};

static struct tracked *find_or_add(struct watcher *w, const char *path)
{
    for (size_t i = 0; i < w->count; i++)
        if (strcmp(w->files[i].path, path) == 0)
            return &w->files[i];
    if (w->count == MAX_TRACKED)
        return NULL;
    char *copy = strdup(path);
    if (copy == NULL)
        return NULL;
    struct tracked *t = &w->files[w->count++];
    t->path = copy;
    t->last_low = 0;
    t->jumped_at = 0;
    return t;
}

/* Take one snapshot of dir at time now (must be > 0). Returns 1 if at least
 * min_jumps files jumped from low to high entropy within the last window
 * seconds, 0 if not, -1 if dir cannot be opened. w must start zeroed. */
int watch_dir(struct watcher *w, const char *dir, time_t now,
              time_t window, size_t min_jumps)
{
    DIR *d = opendir(dir);
    if (d == NULL)
        return -1;

    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        char *path = join_path(dir, e->d_name);
        if (path == NULL)
            break;
        double h;
        size_t len;
        if (file_entropy(path, &h, &len) == 0 && len > 0) {
            struct tracked *t = find_or_add(w, path);
            if (t != NULL && h <= LOW_ENTROPY) {
                t->last_low = now;
                t->jumped_at = 0;
            } else if (t != NULL && h >= HIGH_ENTROPY && t->last_low != 0) {
                if (now - t->last_low <= window)
                    t->jumped_at = now;
                t->last_low = 0;        /* count each jump only once */
            }
        }
        free(path);
    }
    closedir(d);

    size_t jumps = 0;
    for (size_t i = 0; i < w->count; i++)
        if (w->files[i].jumped_at != 0 && now - w->files[i].jumped_at <= window)
            jumps++;
    return jumps >= min_jumps ? 1 : 0;
}

void watch_free(struct watcher *w)
{
    for (size_t i = 0; i < w->count; i++)
        free(w->files[i].path);
    w->count = 0;
}
