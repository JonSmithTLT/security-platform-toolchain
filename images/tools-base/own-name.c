/* A name for the user and groups of this process, if the image has none: uid1234 and gid1234.
 *
 * People run these images with their own user ID, so that they own the results. The C library then finds no account, and
 * whoami, ssh and Python's pwd.getpwuid() fail. It asks this module after /etc/passwd and /etc/group (/etc/nsswitch.conf),
 * so nothing has to be written when a container starts, and those files stay closed.
 *
 * It answers only for the IDs that this process has already, so it gives nobody a right. The home directory is HOME, which
 * a program with more rights than its caller, such as su, does not take from the environment.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <grp.h>
#include <limits.h>
#include <nss.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define SHOWN __attribute__((visibility("default")))

/* Puts text at *at and moves *at behind it. NULL if there is no room. */
static char *put(char **at, char *end, const char *text)
{
    size_t size = strlen(text) + 1;
    char *start = *at;
    if ((size_t)(end - start) < size)
        return NULL;
    memcpy(start, text, size);
    *at += size;
    return start;
}

static enum nss_status no_room(int *error)
{
    *error = ERANGE; /* the caller tries again with a larger buffer */
    return NSS_STATUS_TRYAGAIN;
}

static enum nss_status not_found(int *error)
{
    *error = ENOENT;
    return NSS_STATUS_NOTFOUND;
}

/* The number in "uid1234". 0 if the name has another form: root always has an account. */
static unsigned int number(const char *name, const char *kind)
{
    char again[32];
    unsigned long value;
    if (strncmp(name, kind, 3) != 0 || name[3] < '1' || name[3] > '9')
        return 0;
    errno = 0;
    value = strtoul(name + 3, NULL, 10);
    if (errno != 0 || value >= UINT_MAX)
        return 0;
    snprintf(again, sizeof again, "%s%lu", kind, value);
    return strcmp(again, name) == 0 ? (unsigned int)value : 0;
}

static int own_group(gid_t gid)
{
    gid_t *groups;
    int count, found = 0;
    if (gid == getgid() || gid == getegid())
        return 1;
    count = getgroups(0, NULL);
    if (count <= 0 || (groups = malloc((size_t)count * sizeof *groups)) == NULL)
        return 0;
    count = getgroups(count, groups);
    while (count > 0 && !found)
        found = groups[--count] == gid;
    free(groups);
    return found;
}

SHOWN enum nss_status _nss_spt_getpwuid_r(uid_t uid, struct passwd *entry, char *buffer, size_t size, int *error)
{
    char name[32], *at = buffer, *end = buffer + size;
    const char *home = secure_getenv("HOME");
    if (uid == 0 || (uid != getuid() && uid != geteuid()))
        return not_found(error);
    snprintf(name, sizeof name, "uid%u", (unsigned int)uid);
    entry->pw_uid = uid;
    entry->pw_gid = getgid();
    if (!(entry->pw_name = put(&at, end, name)) || !(entry->pw_passwd = put(&at, end, "x")) || !(entry->pw_gecos = put(&at, end, ""))
        || !(entry->pw_dir = put(&at, end, home != NULL && home[0] == '/' ? home : "/")) || !(entry->pw_shell = put(&at, end, "/bin/bash")))
        return no_room(error);
    return NSS_STATUS_SUCCESS;
}

SHOWN enum nss_status _nss_spt_getpwnam_r(const char *name, struct passwd *entry, char *buffer, size_t size, int *error)
{
    return _nss_spt_getpwuid_r(number(name, "uid"), entry, buffer, size, error);
}

SHOWN enum nss_status _nss_spt_getgrgid_r(gid_t gid, struct group *entry, char *buffer, size_t size, int *error)
{
    char name[32], *at, *end = buffer + size;
    size_t skip = -(size_t)buffer % sizeof(char *); /* the list of members starts where a pointer may be */
    if (gid == 0 || !own_group(gid))
        return not_found(error);
    if (size < skip + sizeof(char *))
        return no_room(error);
    at = buffer + skip;
    entry->gr_mem = (char **)(void *)at;
    entry->gr_mem[0] = NULL;
    at += sizeof(char *);
    snprintf(name, sizeof name, "gid%u", (unsigned int)gid);
    entry->gr_gid = gid;
    if (!(entry->gr_name = put(&at, end, name)) || !(entry->gr_passwd = put(&at, end, "x")))
        return no_room(error);
    return NSS_STATUS_SUCCESS;
}

SHOWN enum nss_status _nss_spt_getgrnam_r(const char *name, struct group *entry, char *buffer, size_t size, int *error)
{
    return _nss_spt_getgrgid_r(number(name, "gid"), entry, buffer, size, error);
}
