export default function RecentAlerts() {
  return (
    <div className="card shadow mt-4">
      <div className="card-header bg-dark text-white">
        Recent Detections
      </div>

      <div className="card-body">
        <table className="table table-striped">
          <thead>
            <tr>
              <th>Source IP</th>
              <th>Destination</th>
              <th>Prediction</th>
              <th>Confidence</th>
            </tr>
          </thead>

          <tbody>
            <tr>
              <td>192.168.0.5</td>
              <td>8.8.8.8</td>
              <td>
                <span className="badge bg-success">
                  Benign
                </span>
              </td>
              <td>99.98%</td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>
  );
}