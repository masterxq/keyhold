# SPDX-License-Identifier: GPL-3.0-or-later
"""pam.py SERVICE USER [login|passwd] [RHOST]: a login or a change of the password through PAM. The answers to its
questions come from standard input, one per line; the last one is used again. Prints JSON: the result of PAM, the seconds it
took, the questions, the messages, and the
delay after a failure, which is left out. Runs as whoever starts it, like the lock screen."""
import ctypes
import json
import sys
import time

pam = ctypes.CDLL("libpam.so.0")
libc = ctypes.CDLL(None)
libc.strdup.restype = ctypes.c_void_p
libc.calloc.restype = ctypes.c_void_p
RHOST = 4
FAIL_DELAY = 10


class Message(ctypes.Structure):
    _fields_ = [("style", ctypes.c_int), ("text", ctypes.c_char_p)]


class Response(ctypes.Structure):
    _fields_ = [("text", ctypes.c_void_p), ("code", ctypes.c_int)]


Conversation = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_int, ctypes.POINTER(ctypes.POINTER(Message)),
                                ctypes.POINTER(ctypes.POINTER(Response)), ctypes.c_void_p)


class Conv(ctypes.Structure):
    _fields_ = [("conv", Conversation), ("data", ctypes.c_void_p)]


answers = sys.stdin.read().split("\n")
questions = []
texts = []


@Conversation
def converse(count, messages, responses, data):
    reply = ctypes.cast(libc.calloc(count, ctypes.sizeof(Response)), ctypes.POINTER(Response))
    for i in range(count):
        text = messages[i].contents.text.decode()
        if messages[i].contents.style in (1, 2):
            reply[i].text = libc.strdup(answers[min(len(questions), len(answers) - 1)].encode())
            questions.append(text)
        else:
            texts.append(text)
    responses[0] = reply
    return 0


service, user, action, rhost = (sys.argv[1:] + ["login", ""])[:4] if len(sys.argv) > 3 else (*sys.argv[1:], "login", "")
delays = []


@ctypes.CFUNCTYPE(None, ctypes.c_int, ctypes.c_uint, ctypes.c_void_p)
def delay(result, microseconds, data):
    # noted instead of waited for
    if result:
        delays.append(microseconds / 1000000)


handle = ctypes.c_void_p()
conv = Conv(converse, None)
begin = time.monotonic()
pam.pam_start(service.encode(), user.encode(), ctypes.byref(conv), ctypes.byref(handle))
pam.pam_set_item(handle, FAIL_DELAY, delay)
if rhost:
    pam.pam_set_item(handle, RHOST, rhost.encode())
result = pam.pam_chauthtok(handle, 0) if action == "passwd" else pam.pam_authenticate(handle, 0)
pam.pam_end(handle, result)
print(json.dumps({"result": result, "seconds": round(time.monotonic() - begin, 3), "questions": questions, "texts": texts, "delay": max(delays, default=0)}))
