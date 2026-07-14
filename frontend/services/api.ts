const API_URL = "http://127.0.0.1:5000";

export async function getDashboard() {

    const response = await fetch(
        `${API_URL}/api/dashboard`
    );

    return response.json();
}