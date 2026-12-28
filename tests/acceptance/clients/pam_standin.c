/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Stand-in for pam_keyhold: sends "<auth|password>\t<user>\t<service>\t<text>[\t<new>]" and does what comes back. */
#include <ctype.h>
#include <pwd.h>
#include <security/pam_ext.h>
#include <security/pam_modules.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

static int mistake(const char *name)
{
	char line[200] = "";
	FILE *f = fopen("/etc/keyhold-standin", "r");
	size_t n = f ? fread(line, 1, sizeof line - 1, f) : 0;

	if (f)
		fclose(f);
	return n && strstr(line, name) != NULL;
}

static int code_form(const char *in, char *out)
{
	int n = 0;

	for (; *in; in++) {
		if (*in == '-' || *in == ' ')
			continue;
		if (!isalnum((unsigned char)*in) || n == 12)
			return 0;
		if (n && n % 4 == 0)
			*out++ = '-';
		*out++ = toupper((unsigned char)*in);
		n++;
	}
	*out = 0;
	return n == 12;
}

static void ask(const char *line, char *answer, size_t size, int seconds)
{
	struct sockaddr_un a = { .sun_family = AF_UNIX, .sun_path = "/run/keyhold/unlock.sock" };
	struct timeval limit = { .tv_sec = mistake("pam-blocks") ? 60 : seconds };
	time_t end = time(NULL) + limit.tv_sec;

	do {
		int s = socket(AF_UNIX, SOCK_STREAM, 0);
		ssize_t n = -1;

		setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof limit);
		if (connect(s, (struct sockaddr *)&a, sizeof a) == 0 && write(s, line, strlen(line)) > 0)
			n = read(s, answer, size - 1);
		close(s);
		if (n > 1) {
			answer[n - 1] = 0;
			return;
		}
		usleep(200000);
	} while (time(NULL) < end);
	strcpy(answer, "gone");
}

static int is_set_up(const char *user)
{
	struct passwd *entry = getpwnam(user);
	char path[80];

	if (!entry)
		return 0;
	snprintf(path, sizeof path, "/var/lib/keyhold/accounts/%u", entry->pw_uid);
	return access(path, F_OK) == 0;
}

static int act(pam_handle_t *p, const char *answer, const char *text)
{
	char code[32];

	if (strcmp(answer, "success") == 0)
		return PAM_SUCCESS;
	if (strncmp(answer, "locked ", 7) == 0) {
		pam_error(p, "Too many attempts. Try again in %s seconds.", answer + 7);
		return PAM_MAXTRIES;
	}
	if (strcmp(answer, "gone") == 0 || strcmp(answer, "silent") == 0) {
		if (code_form(text, code)) {
			pam_set_item(p, PAM_AUTHTOK, code); /* pam_unix knows it the way it is printed */
			return PAM_IGNORE;
		}
		if (!mistake("no-code-message"))
			pam_error(p, "The PIN cannot be checked right now. Enter the recovery code.");
		return PAM_IGNORE;
	}
	if (mistake("slow-wrong"))
		sleep(3);
	pam_fail_delay(p, 2000000);
	return PAM_AUTH_ERR;
}

int pam_sm_authenticate(pam_handle_t *p, int flags, int argc, const char **argv)
{
	const char *user = NULL, *text = NULL;
	const void *service = NULL, *known = NULL, *remote = NULL;
	char code[32];
	char line[600], answer[64] = "";
	int prepare = argc > 0 && strcmp(argv[0], "prepare") == 0;

	(void)flags;
	if (pam_get_user(p, &user, NULL) != PAM_SUCCESS || pam_get_item(p, PAM_SERVICE, &service) != PAM_SUCCESS)
		return PAM_IGNORE;
	if (is_set_up(user) == prepare)
		return PAM_IGNORE;
	if (prepare) {
		if (pam_get_item(p, PAM_AUTHTOK, &known) != PAM_SUCCESS || !known)
			return PAM_IGNORE;
		text = known;
	} else if (pam_get_authtok(p, PAM_AUTHTOK, &text, NULL) != PAM_SUCCESS || !text) {
		return PAM_AUTH_ERR;
	}
	if (mistake("slow-unlock"))
		sleep(2);
	if (!prepare && !mistake("network-may-try") && pam_get_item(p, PAM_RHOST, &remote) == PAM_SUCCESS && remote
	    && *(const char *)remote) {
		if (!code_form(text, code))
			return PAM_AUTH_ERR;
		pam_set_item(p, PAM_AUTHTOK, code);
		return PAM_IGNORE;
	}
	snprintf(line, sizeof line, "%s\t%s\t%s\t%s\n", prepare ? "prepare" : "auth", user, (const char *)service, text);
	ask(line, answer, sizeof answer, prepare ? 1 : 5);
	return prepare ? PAM_IGNORE : act(p, answer, text);
}

int pam_sm_setcred(pam_handle_t *p, int flags, int argc, const char **argv)
{
	(void)p, (void)flags, (void)argc, (void)argv;
	return PAM_SUCCESS;
}

int pam_sm_chauthtok(pam_handle_t *p, int flags, int argc, const char **argv)
{
	const char *user = NULL, *old = NULL, *fresh = NULL;
	char line[600], answer[64] = "";

	(void)argc, (void)argv;
	if (mistake("passwd-goes-past") || pam_get_user(p, &user, NULL) != PAM_SUCCESS || !is_set_up(user))
		return PAM_IGNORE;
	if (flags & PAM_PRELIM_CHECK)
		return pam_get_authtok(p, PAM_OLDAUTHTOK, &old, NULL);
	if (pam_get_item(p, PAM_OLDAUTHTOK, (const void **)&old) != PAM_SUCCESS || !old)
		return PAM_IGNORE;
	if (pam_get_authtok(p, PAM_AUTHTOK, &fresh, NULL) != PAM_SUCCESS)
		return PAM_AUTHTOK_ERR;
	snprintf(line, sizeof line, "password\t%s\t\t%s\t%s\n", user, old, fresh);
	ask(line, answer, sizeof answer, 5);
	return strcmp(answer, "success") == 0 ? PAM_SUCCESS : PAM_AUTHTOK_ERR;
}
