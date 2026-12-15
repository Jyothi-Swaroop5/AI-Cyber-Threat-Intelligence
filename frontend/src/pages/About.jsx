import {
  Shield,
  BrainCircuit,
  Globe,
  Activity,
  Database,
  Network
} from "lucide-react";


function About() {

  return (

    <div className="about-page">

      {/* Hero Section */}

      <div className="about-hero">

        <div className="about-logo">
          <Shield size={42} />
        </div>

        <h1>AI Cyber Threat Intelligence System</h1>

        <p>
          An intelligent IP-based cybersecurity platform designed
          to assess potential threats, detect unusual patterns,
          and support adaptive defense decisions.
        </p>

        <span className="about-version">
          VERSION 1.0.0
        </span>

      </div>


      {/* System Overview */}

      <div className="about-section">

        <h2>System Overview</h2>

        <p>
          This platform integrates external threat intelligence
          services, machine learning-based anomaly detection,
          and multi-agent reinforcement learning techniques
          to evaluate IP-based security risks.

          It generates threat scores, risk classifications,
          and recommended defense decisions to support
          cybersecurity investigation and analysis.
        </p>

      </div>


      {/* Features */}

      <div className="about-features">


        <div className="about-feature-card">

          <Globe />

          <h3>IP Threat Intelligence</h3>

          <p>
            Collects IP reputation information from external
            threat intelligence services to identify
            potentially malicious IP addresses.
          </p>

        </div>


        <div className="about-feature-card">

          <BrainCircuit />

          <h3>AI Anomaly Detection</h3>

          <p>
            Uses an autoencoder-based anomaly detection
            approach to identify unusual patterns
            through reconstruction error.
          </p>

        </div>


        <div className="about-feature-card">

          <Network />

          <h3>Multi-Agent Analysis</h3>

          <p>
            Combines three specialized agents:
            Threat Detection, Response Intelligence,
            and Security Monitoring for coordinated
            threat assessment.
          </p>

        </div>


        <div className="about-feature-card">

          <Activity />

          <h3>Adaptive Defense Support</h3>

          <p>
            Provides Allow, Monitor, and simulated
            Isolate recommendations based on the
            evaluated threat level.
          </p>

        </div>


        <div className="about-feature-card">

          <Database />

          <h3>Investigation History</h3>

          <p>
            Stores previous IP investigations using
            an SQLite database, allowing users to
            review historical threat assessments.
          </p>

        </div>


      </div>


      {/* Disclaimer */}

      <div className="about-disclaimer">

        <h3>Important Information</h3>

        <p>
          Geolocation information is approximate and depends
          on the availability of external geolocation services.
          Private and local IP addresses are accepted, but
          external reputation services may not provide
          information for these addresses.

          The system does not perform network scanning
          or directly block devices. The Isolate action
          represents a simulated defense recommendation
          rather than actual network enforcement.
        </p>

        <p>
          The reinforcement learning agents currently
          use synthetic demonstration data. Their
          recommendations are intended for decision
          support and demonstration purposes.
        </p>

      </div>


      {/* Footer */}

      <div className="about-footer">

        AI Cyber Threat Intelligence System
        {" "}·{" "}
        Version 1.0.0

      </div>


    </div>

  );

}


export default About;