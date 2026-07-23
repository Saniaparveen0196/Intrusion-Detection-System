import io
import pytest

from app import app


@pytest.fixture
def client():
    app.config["TESTING"] = True

    with app.test_client() as client:
        yield client


def test_home(client):
    response = client.get("/")

    assert response.status_code == 200

    data = response.get_json()

    assert data["message"] == "IDS Backend Running"


def test_dashboard_api(client):
    response = client.get("/api/dashboard")

    assert response.status_code == 200

    data = response.get_json()

    assert "total" in data
    assert "attacks" in data
    assert "benign" in data
    assert "latest" in data

    assert isinstance(data["total"], int)
    assert isinstance(data["attacks"], int)
    assert isinstance(data["benign"], int)
    assert isinstance(data["latest"], list)


def test_predict_without_file(client):
    response = client.post("/predict")

    assert response.status_code == 400

    data = response.get_json()

    assert "error" in data
    assert data["error"] == "No file uploaded"


def test_predict_with_invalid_file(client):
    response = client.post(
        "/predict",
        data={
            "file": (
                io.BytesIO(b"this is not a csv file"),
                "test.txt"
            )
        },
        content_type="multipart/form-data"
    )

    assert response.status_code == 400

    data = response.get_json()

    assert "error" in data
    assert data["error"] == "Only CSV files are allowed"  