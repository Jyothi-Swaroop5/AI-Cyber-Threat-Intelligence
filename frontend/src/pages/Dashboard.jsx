import { useEffect, useState } from "react";
import axios from "axios";
import {
  ShieldCheck,
  ShieldAlert,
  AlertTriangle,
  Activity,
  RefreshCw,
  Globe,
  Clock,
} from "lucide-react";

import {
  ResponsiveContainer,
  AreaChart,
  Area,
  CartesianGrid,
  XAxis,
  YAxis,
  Tooltip,
  PieChart,
  Pie,
  Cell,
} from "recharts";

function Dashboard() {
  const [history, setHistory] = useState([]);
  const [dashboardStats, setDashboardStats] = useState({});
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [backendConnected, setBackendConnected] = useState(false);

const fetchData = async () => {
  try {
    setLoading(true);

    const response = await axios.get(
      "https://ai-cyber-threat-intelligence-hxxp.onrender.com/api/history",
      { timeout: 20000 }
    );

    if (!Array.isArray(response.data)) {
      throw new Error("Invalid history response");
    }

    setHistory(response.data);
    setBackendConnected(true);
    setError("");

  } catch (error) {
    console.error("Dashboard backend error:", error);

    setBackendConnected(false);
    setError("Unable to connect to the backend.");

  } finally {
    setLoading(false);
  }
};

  useEffect(() => {
    fetchData();
  }, []);

  const countRisk = (risk) =>
    history.filter(
      (item) => item.risk_level?.toLowerCase() === risk.toLowerCase()
    ).length;

  const critical = countRisk("Critical");
  const high = countRisk("High");
  const medium = countRisk("Medium");
  const low = countRisk("Low");

  const riskData = [
    { name: "Critical", value: critical, color: "#ef4444" },
    { name: "High", value: high, color: "#f97316" },
    { name: "Medium", value: medium, color: "#eab308" },
    { name: "Low", value: low, color: "#22c55e" },
  ].filter((item) => item.value > 0);

  const trendMap = {};

  history.forEach((item) => {
    const date = item.timestamp?.split(" ")[0] || "Unknown";
    trendMap[date] = (trendMap[date] || 0) + 1;
  });

  const trendData = Object.entries(trendMap)
    .sort(([a], [b]) => a.localeCompare(b))
    .slice(-7)
    .map(([date, count]) => ({
      date: date === "Unknown" ? date : date.slice(5),
      investigations: count,
    }));

  const recentHistory = history.slice(0, 6);

  if (loading) {
    return <div className="soc-loading">Loading security dashboard...</div>;
  }

  return (
    <div className="soc-dashboard">

      {/* HEADER */}

      <div className="soc-header">
        <div>
          <div className="soc-heading-label">
            SECURITY OPERATIONS CENTER
          </div>
          <h1>Threat Intelligence Dashboard</h1>
          <p>Monitor, investigate and analyze suspicious IP activity.</p>
        </div>

        <button className="soc-refresh" onClick={fetchData}>
          <RefreshCw size={16} />
          Refresh
        </button>
      </div>

      {error && <div className="soc-error">{error}</div>}

      {/* STATUS */}

        <div className="soc-status">
          <span
            className="soc-status-dot"
            style={{
              background: backendConnected ? "#22c55e" : "#ef4444",
            }}
          ></span>

          Backend connection status

          <strong>
            {backendConnected ? "Connected" : "Disconnected"}
          </strong>
        </div>

      {/* STATISTICS */}

      <div className="soc-metrics">

        <div className="soc-metric">
          <div className="soc-metric-top">
            <span>Total Investigations</span>
            <Activity />
          </div>
          <h2>{dashboardStats.total_investigations ?? history.length}</h2>
          <small>Recorded IP investigations</small>
        </div>

        <div className="soc-metric critical">
          <div className="soc-metric-top">
            <span>Critical Threats</span>
            <ShieldAlert />
          </div>
          <h2>{critical}</h2>
          <small>Critical risk classifications</small>
        </div>

        <div className="soc-metric high">
          <div className="soc-metric-top">
            <span>High Risk</span>
            <AlertTriangle />
          </div>
          <h2>{high}</h2>
          <small>High-risk classifications</small>
        </div>

        <div className="soc-metric safe">
          <div className="soc-metric-top">
            <span>Low Risk</span>
            <ShieldCheck />
          </div>
          <h2>{low}</h2>
          <small>Low-risk classifications</small>
        </div>

      </div>


      {/* CHARTS */}

      <div className="soc-chart-grid">

        <div className="soc-panel">
          <div className="soc-panel-heading">
            <div>
              <h3>Investigation Activity</h3>
              <p>Recent investigation records by date</p>
            </div>
            <Activity size={20} />
          </div>

          <div className="soc-chart">
            {trendData.length === 0 ? (
              <p className="soc-empty">No activity data available.</p>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={trendData}>
                  <defs>
                    <linearGradient id="activityGradient" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="0%" stopColor="#3b82f6" stopOpacity={0.4} />
                      <stop offset="100%" stopColor="#3b82f6" stopOpacity={0} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid stroke="#26364d" strokeDasharray="3 3" />
                  <XAxis dataKey="date" stroke="#94a3b8" />
                  <YAxis allowDecimals={false} stroke="#94a3b8" />
                  <Tooltip
                    contentStyle={{
                      background: "#111c2e",
                      border: "1px solid #334155",
                      borderRadius: "8px",
                      color: "#fff",
                    }}
                  />
                  <Area
                    type="monotone"
                    dataKey="investigations"
                    stroke="#3b82f6"
                    strokeWidth={3}
                    fill="url(#activityGradient)"
                  />
                </AreaChart>
              </ResponsiveContainer>
            )}
          </div>
        </div>

        <div className="soc-panel">
          <div className="soc-panel-heading">
            <div>
              <h3>Threat Distribution</h3>
              <p>Classification of investigated IPs</p>
            </div>
            <ShieldAlert size={20} />
          </div>

          <div className="soc-pie-area">
            {riskData.length === 0 ? (
              <p className="soc-empty">No threat data available.</p>
            ) : (
              <>
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={riskData}
                      dataKey="value"
                      nameKey="name"
                      cx="50%"
                      cy="50%"
                      innerRadius={65}
                      outerRadius={100}
                      paddingAngle={4}
                    >
                      {riskData.map((entry) => (
                        <Cell key={entry.name} fill={entry.color} />
                      ))}
                    </Pie>
                    <Tooltip />
                  </PieChart>
                </ResponsiveContainer>

                <div className="soc-legend">
                  {riskData.map((item) => (
                    <div key={item.name}>
                      <span style={{ background: item.color }}></span>
                      {item.name}
                      <strong>{item.value}</strong>
                    </div>
                  ))}
                </div>
              </>
            )}
          </div>
        </div>

      </div>

      {/* RECENT INVESTIGATIONS */}

      <div className="soc-panel soc-recent">
        <div className="soc-panel-heading">
          <div>
            <h3>Recent Investigations</h3>
            <p>Latest IP threat analysis records</p>
          </div>
          <Clock size={20} />
        </div>

        {recentHistory.length === 0 ? (
          <p className="soc-empty">No investigations recorded yet.</p>
        ) : (
          <div className="soc-table-wrapper">
            <table className="soc-table">
              <thead>
                <tr>
                  <th>IP ADDRESS</th>
                  <th>COUNTRY</th>
                  <th>THREAT SCORE</th>
                  <th>RISK LEVEL</th>
                  <th>DECISION</th>
                  <th>TIMESTAMP</th>
                </tr>
              </thead>

              <tbody>
                {recentHistory.map((item) => (
                  <tr key={item.id}>
                    <td>{item.ip}</td>
                    <td>
                      <Globe size={13} className="soc-inline-icon" />
                      {item.country || "Unknown"}
                    </td>
                    <td>{item.threat_score}</td>
                    <td>
                      <span className={`soc-badge ${item.risk_level?.toLowerCase()}`}>
                        {item.risk_level}
                      </span>
                    </td>
                    <td>{item.final_decision}</td>
                    <td>{item.timestamp}</td>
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

export default Dashboard;