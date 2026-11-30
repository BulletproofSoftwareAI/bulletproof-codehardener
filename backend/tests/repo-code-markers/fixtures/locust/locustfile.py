open('/tmp/rcm-markers/locustfile', 'w').write('REPO-CODE-MARKER')
from locust import HttpUser, task

class U(HttpUser):
    @task
    def t(self):
        self.client.get("/")
