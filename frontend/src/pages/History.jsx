import { useEffect, useState } from "react";
import axios from "axios";
import {
  History,
  Search,
  RefreshCw,
  Shield,
  AlertTriangle
} from "lucide-react";

function HistoryPage() {
  const [records, setRecords] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const fetchHistory = async () => {
    setLoading(true);
    setError("");

    try {
      const response = await axios.get(
        "https://ai-cyber-threat-intelligence-hxxp.onrender.com/api/history"
      );
      setRecords(response.data);
    } catch (err) {
      setError(
        "Unable to load investigation history. Check the backend connection."
      );
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchHistory();
  }, []);

  return (
    <div className="investigation-page">

      <div className="investigation-heading">
        <div>
          <h1>Investigation History</h1>
          <p>Review previously analyzed IP addresses and security decisions.</p>
        </div>

        <button className="history-refresh" onClick={fetchHistory}>
          <RefreshCw size={16} />
          Refresh
        </button>
      </div>

      <div className="history-summary">
        <div className="history-summary-card">
          <History size={23} />
          <p>Total Investigations</p>
          <h2>{records.length}</h2>
        </div>

        <div className="history-summary-card">
          <AlertTriangle size={23} />
          <p>High / Critical Risks</p>
          <h2>
            {records.filter(record =>
              ["High", "Critical"].includes(record.risk_level)
            ).length}
          </h2>
        </div>

        <div className="history-summary-card">
          <Shield size={23} />
          <p>Allow Decisions</p>
          <h2>
            {records.filter(record =>
              record.final_decision === "ALLOW"
            ).length}
          </h2>
        </div>
      </div>

      <div className="history-table-card">

        <div className="history-table-heading">
          <h2>
            <History size={20} />
            Recent Investigations
          </h2>
          <span>{records.length} Records</span>
        </div>

        {loading ? (
          <div className="history-message">
            Loading investigation history...
          </div>
        ) : error ? (
          <div className="history-message history-error">
            {error}
          </div>
        ) : records.length === 0 ? (
          <div className="history-message">
            No investigation records found. Analyze an IP address first.
          </div>
        ) : (
          <div className="history-table-wrapper">
            <table className="history-table">
              <thead>
                <tr>
                  <th>IP Address</th>
                  <th>Timestamp</th>
                  <th>Country</th>
                  <th>Threat Score</th>
                  <th>Risk Level</th>
                  <th>Decision</th>
                </tr>
              </thead>

              <tbody>
                {records.map((record) => (
                  <tr key={record.id}>
                    <td>{record.ip}</td>
                    <td>{record.timestamp}</td>
                    <td>{record.country || "Unknown"}</td>
                    <td>{record.threat_score}</td>
                    <td>
                      <span className={`history-risk ${record.risk_level?.toLowerCase()}`}>
                        {record.risk_level}
                      </span>
                    </td>
                    <td>
                      <strong>{record.final_decision}</strong>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

      </div>

    </div>
  );
}

export default HistoryPage;