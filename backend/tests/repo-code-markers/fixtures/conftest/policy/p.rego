package main

import rego.v1

deny contains msg if {
	msg := "REPO-CODE-MARKER conftest policy evaluated"
}
