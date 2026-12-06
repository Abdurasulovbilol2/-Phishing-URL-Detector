import pytest

from app import app
from database import add_scan, delete_scan, get_scans, initialise_database


@pytest.fixture(autouse=True)
def clean_database():
    initialise_database()
    for scan in get_scans():
        delete_scan(scan["id"])
    yield
    for scan in get_scans():
        delete_scan(scan["id"])


def test_pages_render():
    client = app.test_client()
    assert client.get("/").status_code == 200
    assert client.get("/dashboard").status_code == 200
    assert client.get("/history").status_code == 200


def test_valid_scan_is_stored_and_rendered():
    client = app.test_client()
    response = client.post("/", data={"url": "https://example.com"})
    assert response.status_code == 200
    assert b"https://example.com" in response.data
    assert len(get_scans()) == 1


def test_invalid_scan_is_rejected():
    client = app.test_client()
    response = client.post("/", data={"url": ""}, follow_redirects=True)
    assert b"Please enter a URL" in response.data
    assert get_scans() == []


def test_history_delete_removes_record():
    scan_id = add_scan("https://example.com", 10, "Low Risk")
    client = app.test_client()
    response = client.post(f"/history/{scan_id}/delete", follow_redirects=True)
    assert response.status_code == 200
    assert get_scans() == []
