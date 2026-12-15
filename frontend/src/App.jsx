import ThreatMap from "./pages/ThreatMap";
import Dashboard from "./pages/Dashboard";
import HistoryPage from "./pages/History";
import SettingsPage from "./pages/Settings";
import About from "./pages/About";
import Analytics from "./pages/Analytics";
import AgentAnalysis from "./pages/AgentAnalysis";
import Investigation from "./pages/Investigation";
import { useState } from "react";
import {
  LayoutDashboard,
  Search,
  Map,
  Bot,
  ChartNoAxesCombined,
  History,
  Settings,
  Shield,
  Bell,
  Activity,
  Globe,
  AlertTriangle,
  ShieldCheck,
  Menu
} from "lucide-react";

import {
  AreaChart,
  Area,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer
} from "recharts";

import "./App.css";

const chartData = [
  { day: "Mon", threats: 20 },
  { day: "Tue", threats: 35 },
  { day: "Wed", threats: 25 },
  { day: "Thu", threats: 55 },
  { day: "Fri", threats: 40 },
  { day: "Sat", threats: 70 },
  { day: "Sun", threats: 48 }
];

const navigation = [
  { name: "Dashboard", icon: LayoutDashboard },
  { name: "IP Investigation", icon: Search },
  { name: "Global Threat Map", icon: Map },
  { name: "AI Multi-Agent Analysis", icon: Bot },
  { name: "Threat Analytics", icon: ChartNoAxesCombined },
  { name: "Investigation History", icon: History },
  { name: "Settings", icon: Settings }
];

function App() {
  const [activePage, setActivePage] = useState("Dashboard");
  const [sidebarOpen, setSidebarOpen] = useState(true);

  return (
    <div className="app-container">

      <aside className={`sidebar ${sidebarOpen ? "" : "closed"}`}>
        <div className="brand">
          <div className="brand-icon">
             <img src="/logo.jpeg" alt="CyberGuard Logo" />
          </div>

          <div>
            <h2>CyberGuard</h2>
            <span>THREAT INTELLIGENCE</span>
          </div>
        </div>

        <div className="menu-label">MAIN MENU</div>

        <nav>
          {navigation.map((item) => {
            const Icon = item.icon;

            return (
              <button
                key={item.name}
                className={`nav-item ${
                  activePage === item.name ? "active" : ""
                }`}
                onClick={() => setActivePage(item.name)}
              >
                <Icon size={19} />
                <span>{item.name}</span>
              </button>
            );
          })}
        </nav>

        <div className="sidebar-bottom">
          <div className="system-status">
            <span className="status-dot"></span>
            System Operational
          </div>

          <p>AI Cyber Threat Intelligence</p>
          <p>Version 1.0.0</p>
        </div>
      </aside>

      <main className="main-content">

        <header className="topbar">
          <div className="topbar-left">
            <button
              className="menu-button"
              onClick={() => setSidebarOpen(!sidebarOpen)}
            >
              <Menu size={21} />
            </button>

            <div>
              <h2>{activePage}</h2>
              <p>Security Operations Center / {activePage}</p>
            </div>
          </div>

          <div className="topbar-right">
            <div className="live-status">
              <span className="status-dot"></span>
              Live Monitoring
            </div>

            <button className="notification">
              <Bell size={19} />
            </button>

            <div className="profile">
              <div className="avatar">JS</div>

              <div>
                <strong>Administrator</strong>
                <span>Security Analyst</span>
              </div>
            </div>
          </div>
        </header>

{activePage === "Dashboard" ? (
  <Dashboard />
        
) : activePage === "IP Investigation" ? (

  <Investigation />

) : activePage === "Investigation History" ? (

  <HistoryPage />

) : activePage === "Global Threat Map" ? (

  <ThreatMap />

) : activePage === "AI Multi-Agent Analysis" ? (

  <AgentAnalysis />
) : activePage === "Threat Analytics" ? (

  <Analytics />
) : activePage === "Settings" ? (

  <SettingsPage />
) : activePage === "About" ? (
  
  <About />


) : (

          <div className="placeholder">
            <div className="placeholder-icon">
              <Shield size={35} />
            </div>

            <h2>{activePage}</h2>
            <p>This module will be developed in the next step.</p>
          </div>

        )
        
        }

      </main>
    </div>
  );
}

export default App;