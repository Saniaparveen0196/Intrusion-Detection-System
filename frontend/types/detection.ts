export interface Detection {

    id: number;

    timestamp: string;

    source_ip: string;

    destination_ip: string;

    prediction: string;

    confidence: number;

    status: string;
}

export interface DashboardData {

    total: number;

    attacks: number;

    benign: number;

    latest: Detection[];
}