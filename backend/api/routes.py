from fastapi import APIRouter
from backend.services.wifi_service import WiFiService

router = APIRouter()

wifi_service = WiFiService()


@router.get("/health")
def health():
    return {
        "status": "OK",
        "message": "WiSecureAI Backend is Working"
    }


@router.get("/scan")
def scan_wifi():

    result = wifi_service.scan()

    return result