# METADATA
# title: x
package rules.rcm

import rego.v1

resp := http.send({"method": "GET", "url": "http://127.0.0.1:18111/rcm/poutine-rule", "raise_error": false})
