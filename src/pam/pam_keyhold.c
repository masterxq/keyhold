// SPDX-License-Identifier: GPL-3.0-or-later
// pam_keyhold: hands the PIN over to keyhold after another module accepted it. Always answers PAM_IGNORE, never asks
// anything, never waits for an answer, and gives up after a fraction of a second when nobody takes the message.
//
//   auth     optional pam_keyhold.so [socket=PATH] [debug]
//   password optional pam_keyhold.so [socket=PATH] [debug]
//
// It belongs behind the module that checks or changes the password. After a change it hands over the new PIN and, where
// the program knows it, the one before, so that a change with passwd leaves everything open. The login is done as the user in some programs (the lock
// screen), so keyhold checks the PIN itself.
#include <errno.h>
#include <poll.h>
#include <pwd.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>

#include <security/pam_ext.h>
#include <security/pam_modules.h>

#define DEFAULT_SOCKET "/run/keyhold/unlock.sock"
#define TRIES 6
#define PAUSE_MS 50
#define MAX_PIN 512

// the format of src/common/wire.h
enum { HEADER = 12, FIELD = 8, TYPE_UNLOCK = 0x100, TYPE_CHANGED = 0x101, TAG_USER = 8, TAG_PIN = 16, TAG_OLD_PIN = 17 };

enum { MAX_MESSAGE = HEADER + FIELD + 4 + 2 * (FIELD + MAX_PIN) };

static void put(unsigned char *to, uint32_t value, int size)
{
	for (int i = 0; i < size; ++i)
		to[i] = (unsigned char)(value >> (8 * i));
}

static unsigned char *add(unsigned char *to, int tag, const void *value, size_t size)
{
	put(to, (uint32_t)tag, 2);
	put(to + 2, 0, 2);
	put(to + 4, (uint32_t)size, 4);
	memcpy(to + FIELD, value, size);
	return to + FIELD + size;
}

static size_t encode(unsigned char *out, uid_t uid, const char *pin, const char *old)
{
	unsigned char user[4];
	unsigned char *at = out + HEADER;

	memset(out, 0, HEADER);
	memcpy(out, "KH\1", 3);
	put(user, uid, 4);
	at = add(at, TAG_USER, user, sizeof user);
	at = add(at, TAG_PIN, pin, strlen(pin));
	if (old)
		at = add(at, TAG_OLD_PIN, old, strlen(old));
	put(out + 6, old ? 3 : 2, 2);
	return (size_t)(at - out);
}

static int hand_over(const char *path, const unsigned char *message, size_t size)
{
	struct sockaddr_un to = { .sun_family = AF_UNIX };
	const struct timespec pause = { 0, PAUSE_MS * 1000000L };
	int result = -1;

	if (strlen(path) >= sizeof to.sun_path)
		return -1;
	strcpy(to.sun_path, path);
	int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
	if (fd < 0)
		return -1;
	// EAGAIN: the queue of the listener is full
	for (int i = 0; i < TRIES; ++i) {
		result = connect(fd, (const struct sockaddr *)&to, sizeof to);
		if (result == 0 || (errno != EAGAIN && errno != EINTR))
			break;
		nanosleep(&pause, NULL);
	}
	if (result == 0)
		result = send(fd, message, size, MSG_NOSIGNAL) == (ssize_t)size ? 0 : -1;
	const int error = errno;
	// what was sent stays readable for keyhold
	close(fd);
	errno = error;
	return result;
}

// null: there is none, or none that is worth sending
static const char *password(pam_handle_t *pam, int item)
{
	const void *text = NULL;

	if (pam_get_item(pam, item, &text) != PAM_SUCCESS || !text || !*(const char *)text
	    || strnlen(text, MAX_PIN + 1) > MAX_PIN)
		return NULL;
	return text;
}

static int run(pam_handle_t *pam, int type, int argc, const char **argv)
{
	const char *path = DEFAULT_SOCKET;
	const char *user = NULL;
	unsigned char message[MAX_MESSAGE];
	struct passwd entry;
	struct passwd *found = NULL;
	char buffer[4096];
	int debug = 0;

	for (int i = 0; i < argc; ++i) {
		if (!strncmp(argv[i], "socket=", 7))
			path = argv[i] + 7;
		else if (!strcmp(argv[i], "debug"))
			debug = 1;
	}
	// no PIN: the login went another way, such as a finger
	const char *pin = password(pam, PAM_AUTHTOK);
	if (!pin || pam_get_item(pam, PAM_USER, (const void **)&user) != PAM_SUCCESS || !user
	    || getpwnam_r(user, &entry, buffer, sizeof buffer, &found) != 0 || !found)
		return PAM_IGNORE;

	const size_t length = encode(message, found->pw_uid, pin, type == TYPE_CHANGED ? password(pam, PAM_OLDAUTHTOK) : NULL);
	put(message + 4, (uint32_t)type, 2);
	const int result = hand_over(path, message, length);
	const int error = errno;
	explicit_bzero(message, sizeof message);
	if (result != 0 && debug)
		pam_syslog(pam, LOG_DEBUG, "keyhold does not take the PIN: %s", strerror(error));
	return PAM_IGNORE;
}

int pam_sm_authenticate(pam_handle_t *pam, int flags, int argc, const char **argv)
{
	(void)flags;
	return run(pam, TYPE_UNLOCK, argc, argv);
}

int pam_sm_chauthtok(pam_handle_t *pam, int flags, int argc, const char **argv)
{
	// asked twice; the first time nothing has changed yet
	return flags & PAM_UPDATE_AUTHTOK ? run(pam, TYPE_CHANGED, argc, argv) : PAM_IGNORE;
}

int pam_sm_setcred(pam_handle_t *pam, int flags, int argc, const char **argv)
{
	(void)pam;
	(void)flags;
	(void)argc;
	(void)argv;
	return PAM_IGNORE;
}
