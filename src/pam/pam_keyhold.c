// SPDX-License-Identifier: GPL-3.0-or-later
// pam_keyhold: hands the PIN over to keyhold after another module accepted it. Always answers PAM_IGNORE, never asks
// anything, never waits for an answer, and gives up after a fraction of a second when nobody takes the message.
//
//   auth optional pam_keyhold.so [socket=PATH] [debug]
//
// It belongs behind the module that checks the password. The login is done as the user in some programs (the lock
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
enum { HEADER = 12, FIELD = 8, TYPE_UNLOCK = 0x100, TAG_USER = 8, TAG_PIN = 16 };

static void put(unsigned char *to, uint32_t value, int size)
{
	for (int i = 0; i < size; ++i)
		to[i] = (unsigned char)(value >> (8 * i));
}

static size_t encode(unsigned char *out, uid_t uid, const char *pin, size_t size)
{
	memset(out, 0, HEADER + FIELD + 4 + FIELD);
	memcpy(out, "KH\1", 3);
	put(out + 4, TYPE_UNLOCK, 2);
	put(out + 6, 2, 2);
	out += HEADER;
	put(out, TAG_USER, 2);
	put(out + 4, 4, 4);
	put(out + FIELD, uid, 4);
	out += FIELD + 4;
	put(out, TAG_PIN, 2);
	put(out + 4, (uint32_t)size, 4);
	memcpy(out + FIELD, pin, size);
	return HEADER + FIELD + 4 + FIELD + size;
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

int pam_sm_authenticate(pam_handle_t *pam, int flags, int argc, const char **argv)
{
	const char *path = DEFAULT_SOCKET;
	const char *user = NULL;
	const void *pin = NULL;
	unsigned char message[HEADER + FIELD + 4 + FIELD + MAX_PIN];
	struct passwd entry;
	struct passwd *found = NULL;
	char buffer[4096];
	int debug = 0;

	(void)flags;
	for (int i = 0; i < argc; ++i) {
		if (!strncmp(argv[i], "socket=", 7))
			path = argv[i] + 7;
		else if (!strcmp(argv[i], "debug"))
			debug = 1;
	}
	// no PIN: the login went another way, such as a finger
	if (pam_get_item(pam, PAM_AUTHTOK, &pin) != PAM_SUCCESS || !pin || !*(const char *)pin)
		return PAM_IGNORE;
	const size_t size = strnlen(pin, MAX_PIN + 1);
	if (size > MAX_PIN || pam_get_item(pam, PAM_USER, (const void **)&user) != PAM_SUCCESS || !user
	    || getpwnam_r(user, &entry, buffer, sizeof buffer, &found) != 0 || !found)
		return PAM_IGNORE;

	const size_t length = encode(message, found->pw_uid, pin, size);
	const int result = hand_over(path, message, length);
	const int error = errno;
	explicit_bzero(message, sizeof message);
	if (result != 0 && debug)
		pam_syslog(pam, LOG_DEBUG, "keyhold does not take the PIN: %s", strerror(error));
	return PAM_IGNORE;
}

int pam_sm_setcred(pam_handle_t *pam, int flags, int argc, const char **argv)
{
	(void)pam;
	(void)flags;
	(void)argc;
	(void)argv;
	return PAM_IGNORE;
}
