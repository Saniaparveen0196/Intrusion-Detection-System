import os
import pytest

from app import app


@pytest.fixture
def client():
    app.config["TESTING"] = True

    with app.test_client() as client:
        yield client


def test_home_endpoint(client):
    response = client.get("/")

    assert response.status_code == 200

    data = response.get_json()

    assert data["message"] == "IDS Backend Running"


def test_dashboard_endpoint(client):
    response = client.get(
        "/api/dashboard",
        headers={
            "X-API-Key": os.environ["IDS_API_KEY"]
        }
    )

    assert response.status_code == 200

    data = response.get_json()

    assert "total" in data
    assert "attacks" in data
    assert "benign" in data
    assert "latest" in data


def test_predict_without_file(client):
    response = client.post(
        "/predict",
        headers={
            "X-API-Key": os.environ["IDS_API_KEY"]
        }
    )

    assert response.status_code == 400

    data = response.get_json()

    assert "error" in data