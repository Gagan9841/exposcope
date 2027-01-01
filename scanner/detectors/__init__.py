"""Security detection modules and their registry.

Detectors inspect normalized content and identify potential
secrets, exposed endpoints, security misconfigurations,
and mobile application security issues.

To add a detector, write its module and list the class in DETECTORS.
Nothing under core/ needs to change.
"""

from scanner.detectors.endpoints.api_urls import ApiUrlDetector
from scanner.detectors.endpoints.internal_hosts import InternalHostDetector
from scanner.detectors.endpoints.websocket import WebSocketDetector
from scanner.detectors.mobile.firebase import GoogleApiKeyDetector
from scanner.detectors.secrets.aws import AwsDetector
from scanner.detectors.secrets.generic import GenericSecretDetector
from scanner.detectors.secrets.github import GitHubDetector
from scanner.detectors.secrets.jwt import JwtDetector
from scanner.detectors.secrets.private_keys import PrivateKeyDetector
from scanner.detectors.secrets.stripe import StripeDetector
from scanner.interfaces.detector import Detector

DETECTORS: tuple[type[Detector], ...] = (
    AwsDetector,
    GitHubDetector,
    JwtDetector,
    PrivateKeyDetector,
    StripeDetector,
    GoogleApiKeyDetector,
    InternalHostDetector,
    ApiUrlDetector,
    WebSocketDetector,
    GenericSecretDetector,
)


def default_detectors() -> list[Detector]:
    return [detector() for detector in DETECTORS]
