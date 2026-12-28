# SPDX-License-Identifier: GPL-3.0-or-later
"""pam.py SERVICE USER: a login through PAM with the password from standard input. Prints the result of PAM and the time
it took. Runs as whoever starts it, like the lock screen."""
import ctypes
import sys
import time

pam = ctypes.CDLL("libpam.so.0")
libc = ctypes.CDLL(None)
libc.strdup.restype = ctypes.c_void_p
libc.calloc.restype = ctypes.c_void_p


class Message(ctypes.Structure):
    _fields_ = [("style", ctypes.c_int), ("text", ctypes.c_char_p)]


class Response(ctypes.Structure):
    _fields_ = [("text", ctypes.c_void_p), ("code", ctypes.c_int)]


Conversation = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_int, ctypes.POINTER(ctypes.POINTER(Message)),
                                ctypes.POINTER(ctypes.POINTER(Response)), ctypes.c_void_p)


class Conv(ctypes.Structure):
    _fields_ = [("conv", Conversation), ("data", ctypes.c_void_p)]


password = sys.stdin.read().encode()


@Conversation
def converse(count, messages, responses, data):
    answers = ctypes.cast(libc.calloc(count, ctypes.sizeof(Response)), ctypes.POINTER(Response))
    for i in range(count):
        if messages[i].contents.style == 1:
            answers[i].text = libc.strdup(password)
    responses[0] = answers
    return 0


handle = ctypes.c_void_p()
conv = Conv(converse, None)
begin = time.monotonic()
pam.pam_start(sys.argv[1].encode(), sys.argv[2].encode(), ctypes.byref(conv), ctypes.byref(handle))
result = pam.pam_authenticate(handle, 0)
pam.pam_end(handle, result)
print(result, round(time.monotonic() - begin, 3))
