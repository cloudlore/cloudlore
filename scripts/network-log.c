// Writes down every address that a program connects to, and every name it looks up.
// scripts/check-emulator.sh loads it into cloudlore, to check that it only talks to the emulator.
// It is a test tool and never part of cloudlore.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#ifndef __APPLE__
#include <dlfcn.h>
#endif

static void note(const char *what, const char *where, int port) {
  const char *path = getenv("NETWORK_LOG");
  FILE *file = path ? fopen(path, "a") : NULL;
  if (!file) abort(); // Better no result than one that looks clean.
  fprintf(file, "%s %s %d\n", what, where ? where : "-", port);
  fclose(file);
}

static void note_address(const char *what, const struct sockaddr *to) {
  char text[INET6_ADDRSTRLEN] = "?";
  if (to && to->sa_family == AF_INET) {
    const struct sockaddr_in *v4 = (const struct sockaddr_in *)to;
    inet_ntop(AF_INET, &v4->sin_addr, text, sizeof text);
    note(what, text, ntohs(v4->sin_port));
  } else if (to && to->sa_family == AF_INET6) {
    const struct sockaddr_in6 *v6 = (const struct sockaddr_in6 *)to;
    inet_ntop(AF_INET6, &v6->sin6_addr, text, sizeof text);
    note(what, text, ntohs(v6->sin6_port));
  } else if (to) {
    note(what, "local", 0);
  }
}

#ifdef __APPLE__
#define REPLACE(ours, theirs)                                                                      \
  __attribute__((used, section("__DATA,__interpose"))) static const void *swap_##theirs[] = {      \
      (const void *)ours, (const void *)theirs};
#define NAME(theirs) logged_##theirs
#define REAL(theirs) theirs
#else
#define REPLACE(ours, theirs)
#define NAME(theirs) theirs
#define REAL(theirs) ((__typeof__(&theirs))dlsym(RTLD_NEXT, #theirs))
#endif

int NAME(connect)(int s, const struct sockaddr *to, socklen_t size) {
  note_address("connect", to);
  return REAL(connect)(s, to, size);
}
REPLACE(logged_connect, connect)

ssize_t NAME(sendto)(int s, const void *data, size_t size, int flags, const struct sockaddr *to,
                     socklen_t to_size) {
  if (to) note_address("sendto", to);
  return REAL(sendto)(s, data, size, flags, to, to_size);
}
REPLACE(logged_sendto, sendto)

ssize_t NAME(sendmsg)(int s, const struct msghdr *message, int flags) {
  if (message && message->msg_name) note_address("sendmsg", message->msg_name);
  return REAL(sendmsg)(s, message, flags);
}
REPLACE(logged_sendmsg, sendmsg)

#ifdef __APPLE__
int NAME(connectx)(int s, const sa_endpoints_t *ends, sae_associd_t id, unsigned flags,
                   const struct iovec *data, unsigned count, size_t *sent, sae_connid_t *made) {
  note_address("connectx", ends ? ends->sae_dstaddr : NULL);
  return REAL(connectx)(s, ends, id, flags, data, count, sent, made);
}
REPLACE(logged_connectx, connectx)
#else
int NAME(sendmmsg)(int s, struct mmsghdr *messages, unsigned count, int flags) {
  for (unsigned i = 0; i < count; i++)
    if (messages[i].msg_hdr.msg_name) note_address("sendmmsg", messages[i].msg_hdr.msg_name);
  return REAL(sendmmsg)(s, messages, count, flags);
}
#endif

int NAME(getaddrinfo)(const char *name, const char *service, const struct addrinfo *hints,
                      struct addrinfo **found) {
  note("lookup", name, 0);
  return REAL(getaddrinfo)(name, service, hints, found);
}
REPLACE(logged_getaddrinfo, getaddrinfo)
