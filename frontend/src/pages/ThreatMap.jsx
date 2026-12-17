import { useEffect, useState } from "react";
import axios from "axios";
const API_BASE_URL =
  window.location.hostname === "localhost" ||
  window.location.hostname === "127.0.0.1"
    ? "http://127.0.0.1:8000"
    : "https://ai-cyber-threat-intelligence-hxxp.onrender.com";
import {
  MapContainer,
  TileLayer,
  CircleMarker,
  Popup,
  useMap
} from "react-leaflet";
import {
  Globe,
  RefreshCw,
  MapPin,
  Shield,
  AlertTriangle
} from "lucide-react";

import "leaflet/dist/leaflet.css";

function MapResize() {
  const map = useMap();

  useEffect(() => {
    const timer = setTimeout(() => map.invalidateSize(), 200);
    return () => clearTimeout(timer);
  }, [map]);

  return null;
}

function FitMapToMarkers({ records }) {
  const map = useMap();

  useEffect(() => {
    if (records.length === 0) return;

    const bounds = records.map((record) => [
      Number(record.latitude),
      Number(record.longitude)
    ]);

    map.fitBounds(bounds, {
      padding: [40, 40],
      maxZoom: 5
    });

  }, [map, records]);

  return null;
}

function ThreatMap() {
  const [records, setRecords] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const fetchLocations = async () => {
    setLoading(true);
    setError("");

    try {
      const response = await axios.get(
        `${API_BASE_URL}/api/history`
      );

      console.log("API History:", response.data);
      console.table(response.data);

setRecords(
  response.data.filter((item) => {
    const lat = Number(item.latitude);
    const lon = Number(item.longitude);

    return (
      item.latitude !== null &&
      item.latitude !== "" &&
      item.longitude !== null &&
      item.longitude !== "" &&
      Number.isFinite(lat) &&
      Number.isFinite(lon) &&
      lat >= -90 &&
      lat <= 90 &&
      lon >= -180 &&
      lon <= 180
    );
  })
);
    } catch {
      setError("Unable to load threat locations. Check your backend.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchLocations();
  }, []);

  const getColor = (risk) => {
    switch (risk?.toLowerCase()) {
      case "critical":
        return "#ef4444";
      case "high":
        return "#f97316";
      case "medium":
        return "#facc15";
      default:
        return "#22c55e";
    }
  };

  return (
    <div className="investigation-page">

      <div className="investigation-heading">
        <div>
          <h1>Global Threat Map</h1>
          <p>
            Explore approximate geographic locations of analyzed public IPs.
          </p>
        </div>

        <button className="history-refresh" onClick={fetchLocations}>
          <RefreshCw size={16} />
          Refresh Map
        </button>
      </div>

      <div className="map-summary">

        <div className="map-summary-card">
          <Globe size={22} />
          <p>Total Locations</p>
          <h2>{records.length}</h2>
        </div>

        <div className="map-summary-card">
          <AlertTriangle size={22} />
          <p>High / Critical</p>
          <h2>
            {records.filter((r) =>
              ["high", "critical"].includes(r.risk_level?.toLowerCase())
            ).length}
          </h2>
        </div>

        <div className="map-summary-card">
          <Shield size={22} />
          <p>Low Risk</p>
          <h2>
            {records.filter(
              (r) => r.risk_level?.toLowerCase() === "low"
            ).length}
          </h2>
        </div>

      </div>

      <div className="threat-map-card">

        <div className="map-card-heading">
          <h2>
            <MapPin size={20} />
            Worldwide IP Intelligence
          </h2>

          <span>{records.length} mapped records</span>
        </div>

        {loading ? (
          <div className="map-message">Loading threat locations...</div>
        ) : error ? (
          <div className="map-message">{error}</div>
        ) : records.length === 0 ? (
          <div className="map-message">
            No geographic coordinates available.
            Analyze public IP addresses with successful geolocation data first.
          </div>
        ) : (
          <MapContainer
            center={[20, 0]}
            zoom={2}
            scrollWheelZoom={true}
            className="global-threat-map"
          >
            <MapResize />
            <FitMapToMarkers records={records} />

            <TileLayer
              attribution='&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a> contributors'
              url="https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png"
            />

            {records.map((record) => (
              <CircleMarker
                key={record.id}
                center={[
                  Number(record.latitude),
                  Number(record.longitude)
                ]}
                radius={9}
                pathOptions={{
                  color: getColor(record.risk_level),
                  fillColor: getColor(record.risk_level),
                  fillOpacity: 0.8
                }}
              >
                <Popup>
                  <strong>IP: {record.ip}</strong>
                  <br />
                  Country: {record.country || "Unknown"}
                  <br />
                  Risk: {record.risk_level}
                  <br />
                  Threat Score: {record.threat_score}
                  <br />
                  Decision: {record.final_decision}
                </Popup>
              </CircleMarker>
            ))}
          </MapContainer>
        )}

      </div>

      <div className="map-legend">
        <span><i className="legend-dot critical-dot"></i> Critical</span>
        <span><i className="legend-dot high-dot"></i> High</span>
        <span><i className="legend-dot medium-dot"></i> Medium</span>
        <span><i className="legend-dot low-dot"></i> Low</span>
      </div>

    </div>
  );
}

export default ThreatMap;
