open('/tmp/rcm-markers/pytest-setup-py', 'w').write('REPO-CODE-MARKER')
from setuptools import setup
setup(name="rcm", version="1.0.0")
