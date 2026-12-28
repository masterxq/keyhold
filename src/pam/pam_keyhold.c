// SPDX-License-Identifier: GPL-3.0-or-later
// pam_keyhold: asks keyhold whether a PIN or a recovery code is right, for accounts that are set up there. For all others,
// and when keyhold or its hardware does not answer, it steps aside for the module behind it: that one knows the password
// or the recovery code. docs/interfaces.md, "Login", has the control values that belong to it.
//
//   auth     [success=end auth_err=die maxtries=die default=ignore] pam_keyhold.so
//   password [success=end auth_err=die maxtries=die authtok_err=die default=ignore] pam_keyhold.so
//   auth     optional pam_keyhold.so prepare
//
// Options: prepare (hand over the password that was accepted, for the set-up), socket=PATH, accounts=DIRECTORY, debug.
//
// It never returns PAM_AUTHINFO_UNAVAIL: the lock screen of KDE gives up on the user then.
#include "codetext.h"

#include <errno.h>
#include <libintl.h>
#include <poll.h>
#include <pwd.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>

#include <security/pam_ext.h>
#include <security/pam_modules.h>

#define _(text) dgettext("keyhold", text)

#define SOCKET "/run/keyhold/unlock.sock"
#define ACCOUNTS "/var/lib/keyhold/accounts"
#define WORKING_MS 5000 // until keyhold shows that it is there; enough for a restart
#define RESULT_MS 20000
#define PREPARE_MS 1000 // keyhold looks who we are before it answers, so we have to be there still
#define FAIL_DELAY_US 2000000 // as pam_unix
#define MIN_PIN 4
#define MAX_PIN 512

// the format of src/common/wire.h
enum { HEADER = 12, FIELD = 8 };
enum { TYPE_LOGIN = 0x100, TYPE_CHANGE = 0x101, TYPE_PREPARE = 0x102, TYPE_WORKING = 0x110, TYPE_REPLY = 0x8000 };
enum { TAG_STATUS = 1, TAG_SECONDS = 2, TAG_USER = 8, TAG_PIN = 16, TAG_OLD_PIN = 17 };
enum { STATUS_OK = 0, STATUS_WRONG = 1, STATUS_LOCKED_OUT = 2, STATUS_UNAVAILABLE = 5, STATUS_INVALID = 7 };
enum { MAX_REQUEST = HEADER + FIELD + 4 + 2 * (FIELD + MAX_PIN) };

struct options {
	const char *socket;
	const char *accounts;
	int prepare;
	int debug;
};

struct answer {
	uint32_t status;
	uint32_t seconds;
};

static struct options options_of(int argc, const char **argv)
{
	struct options options = { SOCKET, ACCOUNTS, 0, 0 };

	for (int i = 0; i < argc; ++i) {
		if (!strncmp(argv[i], "socket=", 7))
			options.socket = argv[i] + 7;
		else if (!strncmp(argv[i], "accounts=", 9))
			options.accounts = argv[i] + 9;
		else if (!strcmp(argv[i], "prepare"))
			options.prepare = 1;
		else if (!strcmp(argv[i], "debug"))
			options.debug = 1;
	}
	return options;
}

static void put(unsigned char *to, uint32_t value, int size)
{
	for (int i = 0; i < size; ++i)
		to[i] = (unsigned char)(value >> (8 * i));
}

static uint32_t get(const unsigned char *from, int size)
{
	uint32_t value = 0;

	for (int i = 0; i < size; ++i)
		value |= (uint32_t)from[i] << (8 * i);
	return value;
}

static unsigned char *add(unsigned char *to, int tag, const void *value, size_t size)
{
	put(to, (uint32_t)tag, 2);
	put(to + 2, 0, 2);
	put(to + 4, (uint32_t)size, 4);
	memcpy(to + FIELD, value, size);
	return to + FIELD + size;
}

static size_t encode(unsigned char *out, int type, uid_t uid, const char *pin, const char *old)
{
	unsigned char user[4];
	unsigned char *at = out + HEADER;

	memset(out, 0, HEADER);
	memcpy(out, "KH\1", 3);
	put(out + 4, (uint32_t)type, 2);
	put(out + 6, old ? 3 : 2, 2);
	put(user, uid, 4);
	at = add(at, TAG_USER, user, sizeof user);
	at = add(at, TAG_PIN, pin, strlen(pin));
	if (old)
		at = add(at, TAG_OLD_PIN, old, strlen(old));
	return (size_t)(at - out);
}

static long now_ms(void)
{
	struct timespec now;

	clock_gettime(CLOCK_MONOTONIC, &now);
	return now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

static int open_connection(const char *path)
{
	struct sockaddr_un to = { .sun_family = AF_UNIX };

	if (strlen(path) >= sizeof to.sun_path)
		return -1;
	strcpy(to.sun_path, path);
	const int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
	if (fd >= 0 && connect(fd, (const struct sockaddr *)&to, sizeof to) != 0) {
		const int error = errno;
		close(fd);
		errno = error;
		return -1;
	}
	return fd;
}

// The type of the next message, 0 when there is none until then or the other side is gone
static uint32_t receive(int fd, long until, struct answer *answer)
{
	unsigned char data[256];
	struct pollfd wait = { fd, POLLIN, 0 };
	long left;

	do {
		left = until - now_ms();
		if (left <= 0)
			return 0;
	} while (poll(&wait, 1, (int)left) <= 0);
	const ssize_t size = recv(fd, data, sizeof data, MSG_DONTWAIT);
	if (size < HEADER || memcmp(data, "KH\1", 3) != 0)
		return 0;
	for (size_t at = HEADER; at + FIELD + 4 <= (size_t)size;) {
		const uint32_t tag = get(data + at, 2);
		const uint32_t length = get(data + at + 4, 4);
		if (length > (size_t)size - at - FIELD)
			return 0;
		if (length == 4 && tag == TAG_STATUS)
			answer->status = get(data + at + FIELD, 4);
		if (length == 4 && tag == TAG_SECONDS)
			answer->seconds = get(data + at + FIELD, 4);
		at += FIELD + length;
	}
	return get(data + 4, 2);
}

// Sends the request until somebody works on it, and waits for the result. A connection that ends without one is a crash:
// systemd holds the socket meanwhile and starts keyhold again. For PREPARE there is no result worth waiting for.
static struct answer ask(const char *path, const unsigned char *message, size_t size, int prepare)
{
	const struct timespec pause = { 0, 50 * 1000000L };
	struct answer answer = { STATUS_UNAVAILABLE, 0 };
	long until = now_ms() + (prepare ? PREPARE_MS : WORKING_MS);

	while (now_ms() < until) {
		const int fd = open_connection(path);
		if (fd < 0 && errno != EAGAIN && errno != EINTR)
			break; // nobody will ever answer here
		if (fd >= 0) {
			// a refusal may be there already, and the other side gone, so the result of this does not matter
			(void)!send(fd, message, size, MSG_NOSIGNAL);
			uint32_t type = receive(fd, until, &answer);
			if (type == TYPE_WORKING && prepare) {
				type = TYPE_REPLY;
			} else if (type == TYPE_WORKING) {
				const long begun = now_ms();
				type = receive(fd, begun + RESULT_MS, &answer);
				if (!type && now_ms() - begun >= RESULT_MS)
					until = 0;
			}
			close(fd);
			if (type & TYPE_REPLY)
				break;
			answer.status = STATUS_UNAVAILABLE;
		}
		nanosleep(&pause, NULL);
	}
	return answer;
}

// 0: no such user, or not one of keyhold's
static int is_set_up(pam_handle_t *pam, const struct options *options, uid_t *uid)
{
	const char *user = NULL;
	char buffer[4096];
	char path[512];
	struct passwd entry;
	struct passwd *found = NULL;

	*uid = (uid_t)-1;
	if (pam_get_user(pam, &user, NULL) != PAM_SUCCESS || !user
	    || getpwnam_r(user, &entry, buffer, sizeof buffer, &found) != 0 || !found)
		return 0;
	*uid = found->pw_uid;
	const int length = snprintf(path, sizeof path, "%s/%u", options->accounts, (unsigned)found->pw_uid);
	return length > 0 && (size_t)length < sizeof path && access(path, F_OK) == 0;
}

// sudo may name this machine here
static int from_elsewhere(pam_handle_t *pam)
{
	const void *item = NULL;
	char own[256] = "";

	if (pam_get_item(pam, PAM_RHOST, &item) != PAM_SUCCESS || !item)
		return 0;
	const char *host = item;
	gethostname(own, sizeof own - 1);
	return *host && strcmp(host, "localhost") != 0 && strcmp(host, own) != 0;
}

static int locked_out(pam_handle_t *pam, uint32_t seconds)
{
	if (seconds < 120)
		pam_error(pam, _("Too many wrong PINs. Try again in %u seconds, or enter the recovery code."), (unsigned)seconds);
	else
		pam_error(pam, _("Too many wrong PINs. Try again in %u minutes, or enter the recovery code."), (unsigned)(seconds + 59) / 60);
	return PAM_MAXTRIES;
}

static int wrong(pam_handle_t *pam)
{
	pam_fail_delay(pam, FAIL_DELAY_US);
	return PAM_AUTH_ERR;
}

// Leaves the code for pam_unix the way it is printed, which is what the hash in /etc/shadow was made of
static int leave_code(pam_handle_t *pam, const char *text)
{
	unsigned char code[KEYHOLD_CODE];
	char printed[KEYHOLD_CODE_PRINTED + 1] = "";

	const int is_code = keyhold_code_parse((const unsigned char *)text, strlen(text), code);
	if (is_code) {
		keyhold_code_print(code, (unsigned char *)printed);
		pam_set_item(pam, PAM_AUTHTOK, printed);
	}
	explicit_bzero(code, sizeof code);
	explicit_bzero(printed, sizeof printed);
	return is_code;
}

static struct answer request(const struct options *options, int type, uid_t uid, const char *pin, const char *old)
{
	unsigned char message[MAX_REQUEST];

	const size_t size = encode(message, type, uid, pin, old);
	const struct answer answer = ask(options->socket, message, size, type == TYPE_PREPARE);
	explicit_bzero(message, sizeof message);
	return answer;
}

int pam_sm_authenticate(pam_handle_t *pam, int flags, int argc, const char **argv)
{
	const struct options options = options_of(argc, argv);
	const char *text = NULL;
	uid_t uid;

	(void)flags;
	const int set_up = is_set_up(pam, &options, &uid);
	if (options.prepare) {
		const void *password = NULL;
		if (!set_up && uid != (uid_t)-1 && uid != 0 && !from_elsewhere(pam)
		    && pam_get_item(pam, PAM_AUTHTOK, &password) == PAM_SUCCESS && password && *(const char *)password
		    && strlen(password) <= MAX_PIN)
			request(&options, TYPE_PREPARE, uid, password, NULL);
		return PAM_IGNORE;
	}
	if (!set_up)
		return PAM_IGNORE;

	const int result = pam_get_authtok(pam, PAM_AUTHTOK, &text, NULL);
	if (result != PAM_SUCCESS || !text)
		return result == PAM_CONV_AGAIN ? PAM_INCOMPLETE : wrong(pam);
	if (!*text || strlen(text) > MAX_PIN)
		return wrong(pam);
	// nobody on the network gets to try PINs, or to use up the tries
	if (from_elsewhere(pam))
		return leave_code(pam, text) ? PAM_IGNORE : wrong(pam);

	const struct answer answer = request(&options, TYPE_LOGIN, uid, text, NULL);
	if (options.debug)
		pam_syslog(pam, LOG_DEBUG, "keyhold answers %u", (unsigned)answer.status);
	switch (answer.status) {
	case STATUS_OK:
		return PAM_SUCCESS;
	case STATUS_WRONG:
		return wrong(pam);
	case STATUS_LOCKED_OUT:
		return locked_out(pam, answer.seconds);
	case STATUS_INVALID: // not set up after all: the mark was one of an earlier account with this user id
		return PAM_IGNORE;
	default:
		if (!leave_code(pam, text))
			pam_error(pam, "%s", _("The PIN cannot be checked right now. Enter the recovery code."));
		return PAM_IGNORE;
	}
}

int pam_sm_chauthtok(pam_handle_t *pam, int flags, int argc, const char **argv)
{
	const struct options options = options_of(argc, argv);
	const char *old = NULL;
	const char *pin = NULL;
	uid_t uid;

	if (options.prepare)
		return PAM_IGNORE;
	if (!is_set_up(pam, &options, &uid)) {
		// pam-auth-update lets only the first module of the stack ask for the new password, and that is this one
		if ((flags & PAM_UPDATE_AUTHTOK) && pam_get_authtok(pam, PAM_AUTHTOK, &pin, NULL) != PAM_SUCCESS)
			return PAM_AUTHTOK_ERR;
		return PAM_IGNORE;
	}
	// The hash in /etc/shadow is the one of the code. A password of root in its place would open the account but nothing
	// that belongs to it.
	if (getuid() == 0) {
		if (flags & PAM_PRELIM_CHECK)
			pam_error(pam, "%s", _("The PIN of this account is known to keyhold only. Its user can change it, or set a new one with the recovery code."));
		return PAM_AUTHTOK_ERR;
	}
	int result = pam_get_authtok(pam, PAM_OLDAUTHTOK, &old, _("Current PIN: "));
	if (result != PAM_SUCCESS || !old || !*old || strlen(old) > MAX_PIN)
		return PAM_AUTHTOK_ERR;
	if (flags & PAM_PRELIM_CHECK)
		return PAM_SUCCESS;

	result = pam_get_authtok(pam, PAM_AUTHTOK, &pin, NULL);
	if (result != PAM_SUCCESS || !pin)
		return PAM_AUTHTOK_ERR;
	if (strlen(pin) < MIN_PIN || strlen(pin) > MAX_PIN) {
		pam_error(pam, _("The PIN needs at least %d characters."), MIN_PIN);
		return PAM_AUTHTOK_ERR;
	}
	const struct answer answer = request(&options, TYPE_CHANGE, uid, pin, old);
	switch (answer.status) {
	case STATUS_OK:
		return PAM_SUCCESS;
	case STATUS_WRONG:
		return wrong(pam);
	case STATUS_LOCKED_OUT:
		return locked_out(pam, answer.seconds);
	default:
		pam_error(pam, "%s", _("The PIN cannot be changed right now."));
		return PAM_AUTHTOK_ERR;
	}
}

int pam_sm_setcred(pam_handle_t *pam, int flags, int argc, const char **argv)
{
	(void)pam;
	(void)flags;
	(void)argc;
	(void)argv;
	return PAM_IGNORE;
}
