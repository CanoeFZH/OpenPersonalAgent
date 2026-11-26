"""Production WeChat Showcase connector running on OpenPersonalAgent's /api/v1/im/* API."""
from .adapter import IMGatewayWechatBackend

__all__ = ['IMGatewayWechatBackend']
