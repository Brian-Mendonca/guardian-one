import os
from unittest.mock import MagicMock

# Set mock env variables for Google Cloud/Vertex AI
os.environ["GOOGLE_CLOUD_PROJECT"] = "mock-project-id"
os.environ["GOOGLE_CLOUD_LOCATION"] = "us-central1"
os.environ["INTEGRATION_TEST"] = "TRUE"

# Mock google auth default credentials to avoid DefaultCredentialsError locally
import google.auth
google.auth.default = MagicMock(return_value=(MagicMock(), "mock-project-id"))

# Mock vertexai init to avoid contacting real Google Cloud services during import/tests
import vertexai
vertexai.init = MagicMock()

# Mock google.cloud.logging.Client to avoid sending log entries to Google Cloud
import google.cloud.logging
google.cloud.logging.Client = MagicMock()
