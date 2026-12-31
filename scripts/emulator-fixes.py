#!/usr/bin/env python3
"""Sits between a test and the emulator and corrects answers that differ from AWS.

Usage: emulator-fixes.py <emulator address> <certificate> <port file>
testdata/README.md lists every difference. Add nothing here that AWS does not really answer.
It only listens on this machine and only forwards to this machine.
With REQUEST_LOG set, it writes every request to that file: service, method, path and action.
"""
import http.client
import http.server
import os
import re
import ssl
import sys
import urllib.parse

target, certificate, port_file = sys.argv[1:4]
address = urllib.parse.urlparse(target)
assert address.hostname == "127.0.0.1", "only for the local emulator"
tls = ssl.create_default_context(cafile=certificate)


def database_addresses(body):
    """AWS gives every database a name of its own. The emulator says 127.0.0.1 for all."""

    def fix(found):
        name = re.search(r"<DBInstanceIdentifier>([^<]*)<", found[0])[1]
        host = f"{name}.abc123.us-east-1.rds.amazonaws.com"
        return found[0].replace("<Address>127.0.0.1<", f"<Address>{host}<")

    return re.sub(r"<DBInstance[ >].*?</DBInstance>", fix, body, flags=re.S)


def public_addresses(data, action, path):
    """Load balancers, API domains and distributions have a name of their own in AWS."""
    if action == "DescribeLoadBalancers":
        return re.sub(r"<DNSName>127\.0\.0\.1[^<]*<", "<DNSName>web-123.us-east-1.elb.amazonaws.com<", data)
    if path.startswith("/v2/domainnames"):
        name = r'\1"d-abc123.execute-api.us-east-1.amazonaws.com"'
        return re.sub(r'("apiGatewayDomainName"\s*:\s*)"127\.0\.0\.1:\d+"', name, data)
    if path.startswith("/2020-05-31/distribution"):
        return re.sub(r"<DomainName>127\.0\.0\.1:\d+<", "<DomainName>d111111abcdef8.cloudfront.net<", data)
    return data


def default_rule_tags(form):
    """In AWS a listener's default rule can have tags. The emulator does not find it. When asked for
    several at once, it says nothing about the others either, so then its error stays. cloudlore asks
    for each one again."""
    arns = [value for name, value in form if name.startswith("ResourceArns.member.")]
    if len(arns) != 1:
        return None
    return (
        "<DescribeTagsResponse><DescribeTagsResult><TagDescriptions>"
        f"<member><ResourceArn>{arns[0]}</ResourceArn><Tags/></member>"
        "</TagDescriptions></DescribeTagsResult></DescribeTagsResponse>"
    )


def default_subnet_group(form):
    """The subnet group `default` is one like any other in AWS. The emulator lists it, but does not
    find it when asked for its tags."""
    return any(name == "ResourceName" and value.endswith(":subgrp:default") for name, value in form)


NO_TAGS = b"""<ListTagsForResourceResponse><ListTagsForResourceResult><TagList/>\
</ListTagsForResourceResult></ListTagsForResourceResponse>"""


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def note(self, body):
        """Which service a request was signed for, and which action it asks for."""
        scope = re.search(r"Credential=[^/]+/\d+/[^/]+/([^/]+)/", self.headers.get("authorization", ""))
        action = self.headers.get("x-amz-target", "").rpartition(".")[2]
        if not action and self.path == "/":
            action = dict(urllib.parse.parse_qsl(body.decode("utf-8", "replace"))).get("Action")
        with open(os.environ["REQUEST_LOG"], "a") as log:
            log.write(f"{scope[1] if scope else '-'} {self.command} {self.path} {action or '-'}\n")

    def forward(self):
        body = self.rfile.read(int(self.headers.get("content-length", 0)))
        if "REQUEST_LOG" in os.environ:
            self.note(body)
        upstream = http.client.HTTPSConnection(address.hostname, address.port, context=tls)
        upstream.request(self.command, self.path, body, dict(self.headers.items()))
        answer = upstream.getresponse()
        status, data = answer.status, answer.read()
        # The emulator puts the address it was called on into queue URLs. The seed script called it directly.
        here = f"https://127.0.0.1:{self.server.server_port}/".encode()
        data = data.replace(here, f"https://{address.netloc}/".encode())
        form = urllib.parse.parse_qsl(body.decode("utf-8", "replace")) if self.path == "/" else []
        action = dict(form).get("Action")
        if action == "DescribeDBInstances":
            data = database_addresses(data.decode()).encode()
        if action == "DescribeTags" and b"<Code>RuleNotFound</Code>" in data and (tags := default_rule_tags(form)):
            status, data = 200, tags.encode()
        missing = b"<Code>DBSubnetGroupNotFoundFault</Code>" in data
        if action == "ListTagsForResource" and missing and default_subnet_group(form):
            status, data = 200, NO_TAGS
        if self.headers.get("x-amz-target") == "TrentService.GetKeyPolicy" and b'"AWS_RAM"' in body:
            # The emulator does not know this policy name. See testdata/README.md.
            status, data = 400, b'{"__type":"NotFoundException"}'
        if status == 200:
            data = public_addresses(data.decode(), action, self.path).encode()
        self.send_response(status)
        for name, value in answer.getheaders():
            if name.lower() not in ("content-length", "transfer-encoding", "connection"):
                self.send_header(name, value)
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = do_PUT = do_DELETE = do_HEAD = forward

    def log_message(self, *_):
        pass


server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
with open(port_file, "w") as file:
    file.write(str(server.server_port))
server.serve_forever()
