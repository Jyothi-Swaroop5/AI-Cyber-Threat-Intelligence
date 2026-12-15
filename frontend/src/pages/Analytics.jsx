import { useEffect, useState } from "react";
import axios from "axios";

import {
  ResponsiveContainer,
  PieChart,
  Pie,
  Cell,
  Tooltip,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
} from "recharts";

import {
  Activity,
  ShieldAlert,
  ShieldCheck,
  RefreshCw,
  TrendingUp,
} from "lucide-react";

const API = "https://ai-cyber-threat-intelligence-hxxp.onrender.com";

const COLORS = {
  Critical: "#ef4444",
  High: "#f97316",
  Medium: "#eab308",
  Low: "#22c55e",
};

function Analytics() {
  const [history, setHistory] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const fetchData = async () => {
    try {
      setLoading(true);

      const response = await axios.get(`${API}/api/history`);

      setHistory(
        Array.isArray(response.data) ? response.data : []
      );

      setError("");
    } catch (err) {
      setError("Unable to load threat analytics. Check the backend.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchData();
  }, []);

  // RISK STATISTICS
  const countRisk = (risk) =>
    history.filter(
      (item) =>
        item.risk_level?.toLowerCase() === risk.toLowerCase()
    ).length;

  const critical = countRisk("Critical");
  const high = countRisk("High");
  const medium = countRisk("Medium");
  const low = countRisk("Low");

  const total = history.length;

  const averageScore =
    total > 0
      ? (
          history.reduce(
            (sum, item) => sum + (Number(item.threat_score) || 0),
            0
          ) / total
        ).toFixed(1)
      : 0;

  // PIE CHART DATA
  const riskData = [
    { name: "Critical", value: critical },
    { name: "High", value: high },
    { name: "Medium", value: medium },
    { name: "Low", value: low },
  ].filter((item) => item.value > 0);

  // DECISION STATISTICS
  const decisionData = [
    {
      name: "Allow",
      value: history.filter((item) =>
        item.final_decision?.toUpperCase().includes("ALLOW")
      ).length,
    },
    {
      name: "Monitor",
      value: history.filter((item) =>
        item.final_decision?.toUpperCase().includes("MONITOR")
      ).length,
    },
    {
      name: "Isolate",
      value: history.filter((item) =>
        item.final_decision?.toUpperCase().includes("ISOLATE")
      ).length,
    },
  ];

  // THREAT SCORE DISTRIBUTION
  const scoreData = [
    {
      name: "0–20",
      value: history.filter(
        (item) => Number(item.threat_score) <= 20
      ).length,
    },
    {
      name: "21–40",
      value: history.filter(
        (item) =>
          Number(item.threat_score) > 20 &&
          Number(item.threat_score) <= 40
      ).length,
    },
    {
      name: "41–60",
      value: history.filter(
        (item) =>
          Number(item.threat_score) > 40 &&
          Number(item.threat_score) <= 60
      ).length,
    },
    {
      name: "61–80",
      value: history.filter(
        (item) =>
          Number(item.threat_score) > 60 &&
          Number(item.threat_score) <= 80
      ).length,
    },
    {
      name: "81–100",
      value: history.filter(
        (item) => Number(item.threat_score) > 80
      ).length,
    },
  ];

  if (loading) {
    return (
      <div className="analytics-page">
        Loading threat analytics...
      </div>
    );
  }

  return (
    <div className="analytics-page">

      {/* HEADER */}

      <div className="analytics-header">
        <div>
          <span>SECURITY INTELLIGENCE</span>
          <h1>Threat Analytics</h1>
          <p>
            Statistical analysis of recorded IP investigations.
          </p>
        </div>

        <button onClick={fetchData}>
          <RefreshCw size={16} />
          Refresh
        </button>
      </div>

      {error && (
        <div className="analytics-error">
          {error}
        </div>
      )}

      {/* SUMMARY CARDS */}

      <div className="analytics-stats">

        <div className="analytics-stat">
          <Activity />
          <span>Total Investigations</span>
          <h2>{total}</h2>
        </div>

        <div className="analytics-stat">
          <ShieldAlert />
          <span>Critical Threats</span>
          <h2>{critical}</h2>
        </div>

        <div className="analytics-stat">
          <TrendingUp />
          <span>Average Threat Score</span>
          <h2>{averageScore}</h2>
        </div>

        <div className="analytics-stat">
          <ShieldCheck />
          <span>Low Risk IPs</span>
          <h2>{low}</h2>
        </div>

      </div>

      {/* RISK DISTRIBUTION */}

      <div className="analytics-grid">

        <div className="analytics-panel">
          <h3>Risk Level Distribution</h3>
          <p>Distribution of recorded risk classifications</p>

          {riskData.length > 0 ? (
            <ResponsiveContainer width="100%" height={280}>
              <PieChart>
                <Pie
                  data={riskData}
                  dataKey="value"
                  nameKey="name"
                  cx="50%"
                  cy="50%"
                  outerRadius={100}
                  innerRadius={60}
                  paddingAngle={4}
                >
                  {riskData.map((item) => (
                    <Cell
                      key={item.name}
                      fill={COLORS[item.name]}
                    />
                  ))}
                </Pie>
                <Tooltip />
              </PieChart>
            </ResponsiveContainer>
          ) : (
            <p>No risk data available.</p>
          )}
        </div>

        {/* DECISION DISTRIBUTION */}

        <div className="analytics-panel">
          <h3>Security Decision Analysis</h3>
          <p>Agent-generated final decisions</p>

          <ResponsiveContainer width="100%" height={280}>
            <BarChart data={decisionData}>
              <CartesianGrid
                stroke="#26364d"
                strokeDasharray="3 3"
              />
              <XAxis dataKey="name" stroke="#94a3b8" />
              <YAxis allowDecimals={false} stroke="#94a3b8" />
              <Tooltip />
              <Bar
                dataKey="value"
                fill="#3b82f6"
                radius={[6, 6, 0, 0]}
              />
            </BarChart>
          </ResponsiveContainer>
        </div>

      </div>

      {/* SCORE DISTRIBUTION */}

      <div className="analytics-panel analytics-score-panel">
        <h3>Threat Score Distribution</h3>
        <p>Number of investigations across threat score ranges</p>

        <ResponsiveContainer width="100%" height={280}>
          <BarChart data={scoreData}>
            <CartesianGrid
              stroke="#26364d"
              strokeDasharray="3 3"
            />
            <XAxis dataKey="name" stroke="#94a3b8" />
            <YAxis allowDecimals={false} stroke="#94a3b8" />
            <Tooltip />
            <Bar
              dataKey="value"
              fill="#8b5cf6"
              radius={[6, 6, 0, 0]}
            />
          </BarChart>
        </ResponsiveContainer>
      </div>

      <p className="analytics-disclaimer">
        Analytics are calculated from investigation records stored
        in the backend database. They reflect recorded assessments,
        not independently verified malicious activity.
      </p>

    </div>
  );
}

export default Analytics;