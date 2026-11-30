package main

import rego.v1

resp := http.send({"method": "GET", "url": "http://127.0.0.1:18111/rcm/opa-http-send", "raise_error": false})

ips := net.lookup_ip_addr("rcm-opa.localhost")

default allow := false

allow if resp.status_code == 200
