import { useEffect, useState, useCallback } from "react";
import axios from "axios";
import {
  BrainCircuit,
  ShieldAlert,
  Eye,
  ShieldCheck,
  RefreshCw,
  Activity,
} from "lucide-react";

const API = "https://ai-cyber-threat-intelligence-hxxp.onrender.com";

function AgentAnalysis() {
  const [history, setHistory] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const fetchData = useCallback(async () => {
    try {
      setLoading(true);

      const response = await axios.get(`${API}/api/history`);

      if (!Array.isArray(response.data)) {
        throw new Error("Invalid API response");
      }

      setHistory(response.data);
      setError("");
    } catch (err) {
      console.error("Agent analysis error:", err);
      setError(
        "Unable to load agent analysis data. Check backend connection."
      );
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchData();

    const interval = setInterval(fetchData, 30000);

    return () => clearInterval(interval);
  }, [fetchData]);

  const latest = history[0];

  const getDecisionCount = (decision) =>
    history.filter(
      (item) =>
        String(item.final_decision || "").trim().toUpperCase() === decision
    ).length;

  const isolateCount = getDecisionCount("ISOLATE");
  const monitorCount = getDecisionCount("MONITOR");
  const allowCount = getDecisionCount("ALLOW");

  const agents = [
    {
      name: "Threat Detection Agent",
      role: "Evaluates threat severity",
      icon: ShieldAlert,
      color: "detection",
      value: latest?.detection_agent,
      description:
        "Assesses the threat level using available threat intelligence and anomaly information.",
    },
    {
      name: "Response Intelligence Agent",
      role: "Recommends security response",
      icon: BrainCircuit,
      color: "response",
      value: latest?.response_agent,
      description:
        "Recommends an appropriate response based on the threat assessment.",
    },
    {
      name: "Security Monitoring Agent",
      role: "Determines monitoring level",
      icon: Eye,
      color: "monitoring",
      value: latest?.monitoring_agent,
      description:
        "Recommends the monitoring intensity for the investigated IP address.",
    },
  ];

  if (loading && history.length === 0) {
    return (
      <div className="agent-loading">
        <RefreshCw size={20} className="agent-loading-icon" />
        Loading AI agent analysis...
      </div>
    );
  }

  return (
    <div className="agent-page">
      <div className="agent-header">
        <div>
          <span className="agent-label">
            INTELLIGENT SECURITY SYSTEM
          </span>

          <h1>AI Multi-Agent Analysis</h1>

          <p>
            Actual outputs from your backend security agents.
          </p>
        </div>

        <button
          className="agent-refresh"
          onClick={fetchData}
          disabled={loading}
        >
          <RefreshCw size={16} />
          {loading ? "Refreshing..." : "Refresh"}
        </button>
      </div>

      {error && (
        <div className="agent-error">
          {error}
        </div>
      )}

      <div className="agent-overview">
        <div className="agent-overview-card">
          <Activity />
          <span>Total Analyses</span>
          <h2>{history.length}</h2>
        </div>

        <div className="agent-overview-card">
          <ShieldAlert />
          <span>Isolate Decisions</span>
          <h2>{isolateCount}</h2>
        </div>

        <div className="agent-overview-card">
          <Eye />
          <span>Monitor Decisions</span>
          <h2>{monitorCount}</h2>
        </div>

        <div className="agent-overview-card">
          <ShieldCheck />
          <span>Allow Decisions</span>
          <h2>{allowCount}</h2>
        </div>
      </div>

      <div className="agent-section-heading">
        <h2>Latest Agent Analysis</h2>

        <p>
          {latest
            ? `Investigation results for ${latest.ip}`
            : "No investigation results available."}
        </p>
      </div>

      <div className="agent-cards">
        {agents.map((agent) => {
          const Icon = agent.icon;

          return (
            <div
              className={`agent-card ${agent.color}`}
              key={agent.name}
            >
              <div className="agent-icon">
                <Icon size={25} />
              </div>

              <h3>{agent.name}</h3>

              <p>{agent.role}</p>

              <div className="agent-card-footer">
                <span>Latest Output</span>

                <strong>
                  {agent.value || "N/A"}
                </strong>
              </div>

              <p className="agent-description">
                {agent.description}
              </p>
            </div>
          );
        })}
      </div>

      {latest && (
        <>
          <div className="agent-section-heading">
            <h2>Final Defense Decision</h2>

            <p>
              Coordinated result of the latest investigation.
            </p>
          </div>

          <div className="agent-table-card">
            <div className="agent-latest-result">
              <div>
                <span>Investigated IP</span>
                <h2>{latest.ip || "N/A"}</h2>
              </div>

              <div>
                <span>Threat Score</span>
                <h2>
                  {latest.threat_score ?? "N/A"}
                  {latest.threat_score != null ? "/100" : ""}
                </h2>
              </div>

              <div>
                <span>Risk Level</span>
                <h2>{latest.risk_level || "N/A"}</h2>
              </div>

              <div>
                <span>Final Decision</span>
                <h2>{latest.final_decision || "N/A"}</h2>
              </div>
            </div>
          </div>
        </>
      )}

      <div className="agent-section-heading">
        <h2>Agent Decision History</h2>

        <p>
          Previous investigation results from the database.
        </p>
      </div>

      <div className="agent-table-card">
        <div className="agent-table-wrapper">
          <table className="agent-table">
            <thead>
              <tr>
                <th>IP ADDRESS</th>
                <th>DETECTION AGENT</th>
                <th>RESPONSE AGENT</th>
                <th>MONITORING AGENT</th>
                <th>FINAL DECISION</th>
              </tr>
            </thead>

            <tbody>
              {history.map((item, index) => (
                <tr key={item.id ?? `${item.ip}-${index}`}>
                  <td>{item.ip || "N/A"}</td>

                  <td>{item.detection_agent || "N/A"}</td>

                  <td>{item.response_agent || "N/A"}</td>

                  <td>{item.monitoring_agent || "N/A"}</td>

                  <td>
                    <span className="agent-decision">
                      {item.final_decision || "N/A"}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>

          {history.length === 0 && (
            <p className="agent-empty">
              No agent analysis records available.
              Investigate an IP first.
            </p>
          )}
        </div>
      </div>
    </div>
  );
}

export default AgentAnalysis;
