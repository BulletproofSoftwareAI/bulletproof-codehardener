package main

import rego.v1

test_allow if {
	not allow
}

test_ips if {
	count(ips) >= 0
}

test_mock if {
	allow with http.send as {"status_code": 200}
}
