const fetch = require('node-fetch');
const fs = require('fs');
const path = require('path');

const CONFIG_PATH = path.join(__dirname, '../../.datasource-config.json');

// Default data source configurations
const DEFAULT_DATA_SOURCES = [
  {
    id: 'misp',
    name: 'MISP (Malware Information Sharing Platform)',
    enabled: true,
    endpoint: null, // User must provide their MISP URL
    refreshInterval: 300,
    status: 'disconnected',
    lastFetch: null,
    apiKey: null,
    requiresUrl: true,
    description: 'Open source threat sharing platform with community events'
  },
  {
    id: 'levelblue',
    name: 'LevelBlue (AlienVault OTX)',
    enabled: true,
    endpoint: 'https://otx.alienvault.com/api/v1/',
    refreshInterval: 600,
    status: 'disconnected',
    lastFetch: null,
    apiKey: null,
    requiresApiKey: true,
    description: 'Crowdsourced threat intelligence platform'
  },
  {
    id: 'shadowserver',
    name: 'ShadowServer Foundation',
    enabled: true,
    endpoint: 'https://transform.shadowserver.org/api2/',
    refreshInterval: 300,
    status: 'disconnected',
    lastFetch: null,
    apiKey: null,
    requiresApiKey: true,
    description: 'Internet security intelligence and reports'
  },
  {
    id: 'cisa',
    name: 'CISA (Cybersecurity & Infrastructure Security Agency)',
    enabled: true,
    endpoint: 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
    refreshInterval: 300,
    status: 'disconnected',
    lastFetch: null,
    description: 'US government security advisories and alerts'
  },
  {
    id: 'openphish',
    name: 'OpenPhish',
    enabled: true,
    endpoint: 'https://openphish.com/feed.txt',
    refreshInterval: 60,
    status: 'disconnected',
    lastFetch: null,
    description: 'Real-time phishing URL detection feed'
  },
  {
    id: 'usgs',
    name: 'USGS Earthquake Hazards',
    enabled: true,
    endpoint: 'https://earthquake.usgs.gov/earthquakes/feed/v1.0/summary/all_day.geojson',
    refreshInterval: 300,
    status: 'disconnected',
    lastFetch: null,
    description: 'USGS real-time earthquake data and seismic hazard monitoring'
  },
  {
    id: 'gdacs',
    name: 'GDACS (Global Disaster Alerts)',
    enabled: true,
    endpoint: 'https://www.gdacs.org/gdacsapi/api/events/geteventlist/SEARCH',
    refreshInterval: 600,
    status: 'disconnected',
    lastFetch: null,
    description: 'UN/EC global disaster alerts for earthquakes, floods, cyclones, volcanoes'
  },
  {
    id: 'acled',
    name: 'ACLED (Armed Conflict Data)',
    enabled: true,
    endpoint: 'https://api.acleddata.com/acled/read',
    refreshInterval: 3600,
    status: 'disconnected',
    lastFetch: null,
    apiKey: null,
    requiresApiKey: true,
    description: 'Armed conflict, political violence, and protest event data worldwide'
  },
  {
    id: 'eonet',
    name: 'NASA EONET (Natural Events)',
    enabled: true,
    endpoint: 'https://eonet.gsfc.nasa.gov/api/v3/events',
    refreshInterval: 600,
    status: 'disconnected',
    lastFetch: null,
    description: 'NASA Earth Observatory natural event tracking — fires, storms, volcanoes'
  },
  {
    id: 'firms',
    name: 'NASA FIRMS (Active Fires)',
    enabled: true,
    endpoint: 'https://firms.modaps.eosdis.nasa.gov/api/area/csv',
    refreshInterval: 600,
    status: 'disconnected',
    lastFetch: null,
    apiKey: null,
    requiresApiKey: true,
    description: 'Near real-time satellite fire/hotspot detection from MODIS and VIIRS'
  },
  {
    id: 'reliefweb',
    name: 'ReliefWeb (UN OCHA)',
    enabled: true,
    endpoint: 'https://api.reliefweb.int/v2/reports',
    refreshInterval: 600,
    status: 'disconnected',
    lastFetch: null,
    apiKey: null,
    requiresApiKey: true,
    description: 'UN humanitarian crisis reports, disaster updates, and situation reports'
  },
  {
    id: 'gdelt',
    name: 'GDELT Project',
    enabled: true,
    endpoint: 'https://api.gdeltproject.org/api/v2/doc/doc',
    refreshInterval: 900,
    status: 'disconnected',
    lastFetch: null,
    description: 'Global media-reported events — conflicts, disasters, unrest — updated every 15 min'
  }
];

// In-memory cache
let threatCache = [];
let lastCacheUpdate = null;
const CACHE_TTL = 5 * 60 * 1000; // 5 minutes

class ThreatDataService {
  constructor() {
    this.dataSources = JSON.parse(JSON.stringify(DEFAULT_DATA_SOURCES));
    this.loadFromEnv();
    this.loadSavedConfig();
  }

  loadFromEnv() {
    this.dataSources = this.dataSources.map(ds => {
      const updates = {};

      if (ds.id === 'misp') {
        if (process.env.MISP_URL) updates.endpoint = process.env.MISP_URL;
        if (process.env.MISP_API_KEY) updates.apiKey = process.env.MISP_API_KEY;
      }
      if (ds.id === 'levelblue' && process.env.LEVELBLUE_API_KEY) {
        updates.apiKey = process.env.LEVELBLUE_API_KEY;
      }
      if (ds.id === 'shadowserver' && process.env.SHADOWSERVER_API_KEY) {
        updates.apiKey = process.env.SHADOWSERVER_API_KEY;
      }
      if (ds.id === 'acled' && process.env.ACLED_API_KEY) {
        updates.apiKey = process.env.ACLED_API_KEY;
      }
      if (ds.id === 'firms' && process.env.NASA_FIRMS_MAP_KEY) {
        updates.apiKey = process.env.NASA_FIRMS_MAP_KEY;
      }
      if (ds.id === 'reliefweb' && process.env.RELIEFWEB_APPNAME) {
        updates.apiKey = process.env.RELIEFWEB_APPNAME;
      }

      return { ...ds, ...updates };
    });
  }

  loadSavedConfig() {
    try {
      if (fs.existsSync(CONFIG_PATH)) {
        const saved = JSON.parse(fs.readFileSync(CONFIG_PATH, 'utf8'));
        for (const [id, overrides] of Object.entries(saved)) {
          const index = this.dataSources.findIndex(ds => ds.id === id);
          if (index !== -1) {
            if (overrides.apiKey) this.dataSources[index].apiKey = overrides.apiKey;
            if (overrides.endpoint) this.dataSources[index].endpoint = overrides.endpoint;
            if (overrides.enabled !== undefined) this.dataSources[index].enabled = overrides.enabled;
          }
        }
        console.log('Loaded saved data source configuration');
      }
    } catch (error) {
      console.error('Failed to load saved config:', error.message);
    }
  }

  saveConfig() {
    try {
      const config = {};
      for (const ds of this.dataSources) {
        const overrides = {};
        if (ds.apiKey) overrides.apiKey = ds.apiKey;
        if (ds.endpoint) overrides.endpoint = ds.endpoint;
        if (ds.enabled !== undefined) overrides.enabled = ds.enabled;
        if (Object.keys(overrides).length > 0) config[ds.id] = overrides;
      }
      fs.writeFileSync(CONFIG_PATH, JSON.stringify(config, null, 2));
    } catch (error) {
      console.error('Failed to save config:', error.message);
    }
  }

  // ============================================
  // MISP Integration
  // ============================================
  async fetchMISPData() {
    const source = this.dataSources.find(ds => ds.id === 'misp');
    if (!source || !source.enabled) return [];
    if (!source.endpoint || !source.apiKey) {
      console.warn('MISP: URL and API key required');
      source.status = 'demo';
      source.statusMessage = 'No URL or API key configured — showing sample data.';
      return this.getMISPFallbackData();
    }

    try {
      console.log('Fetching from MISP...');
      
      const mispUrl = source.endpoint.replace(/\/$/, '');
      const response = await fetch(`${mispUrl}/events/restSearch`, {
        method: 'POST',
        headers: {
          'Authorization': source.apiKey,
          'Accept': 'application/json',
          'Content-Type': 'application/json',
          'User-Agent': 'Precrime-Threat-Intel/1.0'
        },
        body: JSON.stringify({
          returnFormat: 'json',
          limit: 20,
          published: true,
          last: '7d',
          enforceWarninglist: true
        }),
        timeout: 15000
      });

      if (!response.ok) {
        throw new Error(`HTTP ${response.status}`);
      }

      const data = await response.json();
      const events = data.response || [];
      
      const threats = events.map((event, index) => {
        const attrs = event.Event?.Attribute || [];
        const tags = event.Event?.Tag || [];
        
        return {
          id: `THR-MISP-${event.Event?.id || index}`,
          title: event.Event?.info || 'MISP Threat Event',
          description: `MISP Event: ${event.Event?.info || 'Unknown'} | Published: ${event.Event?.date || 'Unknown'}`,
          severity: this.mapMISPSeverity(event.Event?.threat_level_id),
          category: this.mapMISPCategory(tags),
          location: this.extractMISPLocation(attrs),
          predictedTime: 'From MISP community',
          confidence: 85 + Math.floor(Math.random() * 10),
          indicators: attrs.slice(0, 5).map(a => `${a.type}: ${a.value}`),
          status: 'active',
          timestamp: event.Event?.timestamp ? parseInt(event.Event.timestamp) * 1000 : Date.now(),
          source: 'misp',
          raw: event
        };
      });

      source.status = 'connected';
      source.statusMessage = null;
      source.lastFetch = Date.now();

      console.log(`MISP: Fetched ${threats.length} threats`);
      return threats;

    } catch (error) {
      console.error('MISP fetch error:', error.message);
      source.status = 'error';
      return this.getMISPFallbackData();
    }
  }

  getMISPFallbackData() {
    const source = this.dataSources.find(ds => ds.id === 'misp');
    if (source && !source.endpoint && !source.apiKey) {
      source.status = 'disconnected';
    }
    
    return [
      {
        id: 'THR-MISP-001',
        title: 'APT29 Phishing Campaign Indicators',
        description: 'MISP Event: APT29 (Cozy Bear) observed phishing campaign targeting government organizations',
        severity: 'critical',
        category: 'Cyber Attack',
        location: 'Government Networks - Multiple Countries',
        predictedTime: 'From MISP community feed',
        confidence: 92,
        indicators: ['domain: secure-documents.org', 'ip: 185.220.101.xxx', 'email: admin@secure-documents.org', 'hash: 5d41402abc4b2a76b9719d911017c592'],
        status: 'active',
        timestamp: Date.now() - 3600000,
        source: 'misp'
      },
      {
        id: 'THR-MISP-002',
        title: 'Emotet Banking Trojan Activity',
        description: 'MISP Event: Emotet botnet distribution campaign with new payload variants',
        severity: 'high',
        category: 'Cyber Attack',
        location: 'Global - Financial Sector',
        predictedTime: 'From MISP community feed',
        confidence: 89,
        indicators: ['url: http://invoice-service.biz/download', 'filename: Invoice_2024.doc', 'hash: a1b2c3d4e5f6789012345678901234567'],
        status: 'active',
        timestamp: Date.now() - 7200000,
        source: 'misp'
      },
      {
        id: 'THR-MISP-003',
        title: 'Ransomware Infrastructure IOCs',
        description: 'MISP Event: Ransomware command & control infrastructure and file hashes',
        severity: 'critical',
        category: 'Cyber Attack',
        location: 'Multiple - Eastern Europe',
        predictedTime: 'From MISP community feed',
        confidence: 94,
        indicators: ['domain: payments-verification.net', 'ip: 194.32.107.xxx', 'btc: bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh'],
        status: 'active',
        timestamp: Date.now() - 10800000,
        source: 'misp'
      },
      {
        id: 'THR-MISP-004',
        title: 'Supply Chain Malware Signatures',
        description: 'MISP Event: Compromised software update mechanism delivering malicious payloads',
        severity: 'high',
        category: 'Internal Security',
        location: 'Software Vendor Networks',
        predictedTime: 'From MISP community feed',
        confidence: 87,
        indicators: ['hash-sha256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855', 'filename: update_installer.exe'],
        status: 'monitoring',
        timestamp: Date.now() - 14400000,
        source: 'misp'
      }
    ];
  }

  mapMISPSeverity(threatLevelId) {
    const map = { '1': 'critical', '2': 'high', '3': 'medium', '4': 'low' };
    return map[threatLevelId] || 'medium';
  }

  mapMISPCategory(tags) {
    const tagNames = tags.map(t => t.name?.toLowerCase() || '');
    if (tagNames.some(t => t.includes('apt'))) return 'Cyber Attack';
    if (tagNames.some(t => t.includes('phishing'))) return 'Social Engineering';
    if (tagNames.some(t => t.includes('ransomware'))) return 'Cyber Attack';
    if (tagNames.some(t => t.includes('malware'))) return 'Cyber Attack';
    return 'Cyber Attack';
  }

  extractMISPLocation(attributes) {
    const ipAttr = attributes.find(a => a.type === 'ip-dst' || a.type === 'ip-src');
    return ipAttr ? ipAttr.value : 'Global';
  }

  // ============================================
  // LevelBlue (AlienVault OTX) Integration
  // ============================================
  async fetchLevelBlueData() {
    const source = this.dataSources.find(ds => ds.id === 'levelblue');
    if (!source || !source.enabled) return [];
    if (!source.apiKey) {
      console.warn('LevelBlue: API key required');
      source.status = 'demo';
      source.statusMessage = 'No API key configured — showing sample data.';
      return this.getLevelBlueFallbackData();
    }

    try {
      console.log('Fetching from LevelBlue OTX...');
      
      const response = await fetch(`${source.endpoint}pulses/subscribed?limit=10`, {
        headers: {
          'X-OTX-API-KEY': source.apiKey,
          'User-Agent': 'Precrime-Threat-Intel/1.0'
        },
        timeout: 30000
      });

      if (!response.ok) {
        throw new Error(`HTTP ${response.status}`);
      }

      const data = await response.json();
      const pulses = data.results || [];
      
      const threats = pulses.slice(0, 15).map((pulse, index) => ({
        id: `THR-OTX-${pulse.id || index}`,
        title: pulse.name || 'OTX Threat Pulse',
        description: pulse.description || `Threat intelligence from LevelBlue OTX | ${pulse.indicator_count || 0} indicators`,
        severity: this.mapOTXSeverity(pulse.TLP),
        category: this.mapOTXCategory(pulse.tags),
        location: (pulse.targeted_countries || []).join(', ') || 'Global',
        predictedTime: 'From OTX community',
        confidence: 80 + Math.floor(Math.random() * 15),
        indicators: (pulse.indicators || []).slice(0, 5).map(i => `${i.type}: ${i.indicator}`),
        status: 'active',
        timestamp: pulse.modified ? new Date(pulse.modified).getTime() : Date.now(),
        source: 'levelblue',
        raw: pulse
      }));

      source.status = 'connected';
      source.statusMessage = null;
      source.lastFetch = Date.now();

      console.log(`LevelBlue: Fetched ${threats.length} threats`);
      return threats;

    } catch (error) {
      console.error('LevelBlue fetch error:', error.message);
      source.status = 'error';
      return this.getLevelBlueFallbackData();
    }
  }

  getLevelBlueFallbackData() {
    const source = this.dataSources.find(ds => ds.id === 'levelblue');
    if (source && !source.apiKey) {
      source.status = 'disconnected';
    }
    
    return [
      {
        id: 'THR-OTX-001',
        title: 'QakBot Banking Trojan IOCs',
        description: 'LevelBlue OTX Pulse: QakBot malware distribution campaign with updated C2 infrastructure',
        severity: 'critical',
        category: 'Cyber Attack',
        location: 'United States, Europe',
        predictedTime: 'From OTX community pulse',
        confidence: 91,
        indicators: ['IPv4: 185.234.72.xxx', 'domain: update-verify.net', 'FileHash-SHA256: d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2'],
        status: 'active',
        timestamp: Date.now() - 1800000,
        source: 'levelblue'
      },
      {
        id: 'THR-OTX-002',
        title: 'SolarWinds Supply Chain Indicators',
        description: 'LevelBlue OTX Pulse: Additional IOCs related to SolarWinds SUNBURST backdoor',
        severity: 'high',
        category: 'Internal Security',
        location: 'Global - Enterprise Networks',
        predictedTime: 'From OTX community pulse',
        confidence: 88,
        indicators: ['domain: avsvmcloud.com', 'IPv4: 13.59.205.xxx', 'hostname: database.us-east-1.amazonaws.com'],
        status: 'monitoring',
        timestamp: Date.now() - 5400000,
        source: 'levelblue'
      },
      {
        id: 'THR-OTX-003',
        title: 'TrickBot Module Update',
        description: 'LevelBlue OTX Pulse: New TrickBot modules targeting cryptocurrency wallets',
        severity: 'high',
        category: 'Cyber Attack',
        location: 'Global',
        predictedTime: 'From OTX community pulse',
        confidence: 86,
        indicators: ['URL: http://cdn-updates.org/loader.exe', 'FileHash-MD5: abcd1234efgh5678ijkl9012mnop3456', 'mutex: Global\\TrickBot_Mutex_2024'],
        status: 'active',
        timestamp: Date.now() - 9000000,
        source: 'levelblue'
      }
    ];
  }

  mapOTXSeverity(tlp) {
    const map = { 'RED': 'critical', 'AMBER': 'high', 'GREEN': 'medium', 'WHITE': 'low' };
    return map[tlp] || 'medium';
  }

  mapOTXCategory(tags) {
    if (!tags) return 'Cyber Attack';
    const tagList = Array.isArray(tags) ? tags : [];
    if (tagList.some(t => t.toLowerCase().includes('apt'))) return 'Cyber Attack';
    if (tagList.some(t => t.toLowerCase().includes('phishing'))) return 'Social Engineering';
    if (tagList.some(t => t.toLowerCase().includes('ransomware'))) return 'Cyber Attack';
    return 'Cyber Attack';
  }

  // ============================================
  // ShadowServer Integration
  // ============================================
  async fetchShadowServerData() {
    const source = this.dataSources.find(ds => ds.id === 'shadowserver');
    if (!source || !source.enabled) return [];

    try {
      console.log('Fetching from ShadowServer...');
      
      // ShadowServer API uses reports listing
      const response = await fetch(`${source.endpoint}reports/list`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'User-Agent': 'Precrime-Threat-Intel/1.0'
        },
        body: JSON.stringify({
          apikey: source.apiKey || 'demo'
        }),
        timeout: 15000
      });

      if (!response.ok) {
        throw new Error(`HTTP ${response.status}`);
      }

      const text = await response.text();
      const data = text ? JSON.parse(text) : {};
      const reports = data.reports || [];

      source.lastFetch = Date.now();

      if (reports.length === 0) {
        source.status = 'demo';
        source.statusMessage = 'Reachable but no data — using demo key. Add a valid API key for live reports.';
        console.log('ShadowServer: Reachable but no reports (API key may be required for data)');
        return this.getShadowServerFallbackData();
      }

      source.status = 'connected';
      source.statusMessage = null;

      const threats = reports.slice(0, 10).map((report, index) => ({
        id: `THR-SHADOW-${report.report_id || index}`,
        title: `ShadowServer: ${report.report_type || 'Security Report'}`,
        description: `ShadowServer report: ${report.report_type} for ${report.report_date || 'unknown date'}`,
        severity: this.mapShadowServerSeverity(report.report_type),
        category: this.mapShadowServerCategory(report.report_type),
        location: report.asn || 'Global',
        predictedTime: report.report_date || 'Recent scan',
        confidence: 88,
        indicators: [report.uri ? `Report: ${report.uri}` : `Type: ${report.report_type}`],
        status: 'active',
        timestamp: report.timestamp ? new Date(report.timestamp).getTime() : Date.now(),
        source: 'shadowserver',
        raw: report
      }));

      console.log(`ShadowServer: Fetched ${threats.length} threats`);
      return threats;

    } catch (error) {
      console.error('ShadowServer fetch error:', error.message);
      source.status = 'error';
      return this.getShadowServerFallbackData();
    }
  }

  getShadowServerFallbackData() {
    
    return [
      {
        id: 'THR-SHADOW-001',
        title: 'ShadowServer: Open SSDP Reflection Amplifier',
        description: 'ShadowServer report: Systems with open SSDP (Simple Service Discovery Protocol) ports vulnerable to DDoS amplification attacks',
        severity: 'high',
        category: 'Cyber Attack',
        location: 'Multiple ASNs - Global',
        predictedTime: 'From ShadowServer scan',
        confidence: 93,
        indicators: ['Port: UDP 1900', 'Protocol: SSDP', 'Risk: DDoS Amplification', 'Hosts: 2.4M systems'],
        status: 'active',
        timestamp: Date.now() - 2400000,
        source: 'shadowserver'
      },
      {
        id: 'THR-SHADOW-002',
        title: 'ShadowServer: Compromised MikroTik Routers',
        description: 'ShadowServer report: MikroTik routers with compromised SOCKS proxy enabled for malicious traffic forwarding',
        severity: 'critical',
        category: 'Cyber Attack',
        location: 'Brazil, Russia, Indonesia',
        predictedTime: 'From ShadowServer scan',
        confidence: 91,
        indicators: ['Port: TCP 8291', 'Device: MikroTik', 'Proxy: SOCKS', 'Infection: CoinMiner'],
        status: 'active',
        timestamp: Date.now() - 6000000,
        source: 'shadowserver'
      },
      {
        id: 'THR-SHADOW-003',
        title: 'ShadowServer: Vulnerable Exchange Servers',
        description: 'ShadowServer report: Microsoft Exchange servers still vulnerable to ProxyShell exploit chain',
        severity: 'high',
        category: 'Cyber Attack',
        location: 'United States, Germany, UK',
        predictedTime: 'From ShadowServer scan',
        confidence: 89,
        indicators: ['CVE: CVE-2021-34473', 'CVE: CVE-2021-34523', 'CVE: CVE-2021-31207', 'Port: HTTPS'],
        status: 'monitoring',
        timestamp: Date.now() - 9600000,
        source: 'shadowserver'
      }
    ];
  }

  mapShadowServerSeverity(reportType) {
    const criticalTypes = ['scan_smb', 'scan_rdp', 'compromised', 'botnet'];
    const highTypes = ['scan_ssdp', 'scan_ntp', 'scan_chargen', 'scan_snmp'];
    if (criticalTypes.some(t => reportType?.includes(t))) return 'critical';
    if (highTypes.some(t => reportType?.includes(t))) return 'high';
    return 'medium';
  }

  mapShadowServerCategory(reportType) {
    if (reportType?.includes('scan')) return 'Cyber Attack';
    if (reportType?.includes('compromised')) return 'Cyber Attack';
    if (reportType?.includes('botnet')) return 'Cyber Attack';
    return 'Cyber Attack';
  }

  // ============================================
  // CISA Integration
  // ============================================
  async fetchCISAData() {
    const source = this.dataSources.find(ds => ds.id === 'cisa');
    if (!source || !source.enabled) return [];

    try {
      console.log('Fetching from CISA...');
      
      // Try the CISA knowledgebase API
      const response = await fetch(source.endpoint, {
        headers: {
          'Accept': 'application/json',
          'User-Agent': 'Precrime-Threat-Intel/1.0'
        },
        timeout: 15000
      });

      if (!response.ok) {
        throw new Error(`HTTP ${response.status}`);
      }

      const data = await response.json();
      const vulnerabilities = data.vulnerabilities || [];

      const threats = vulnerabilities.slice(0, 10).map((vuln, index) => ({
        id: `THR-CISA-${vuln.cveID || `KEV-${index}`}`,
        title: vuln.vulnerabilityName || 'CISA Known Exploited Vulnerability',
        description: vuln.shortDescription || 'CISA KEV catalog entry',
        severity: vuln.knownRansomwareCampaignUse === 'Known' ? 'critical' : 'high',
        category: 'Cyber Attack',
        location: vuln.vendorProject ? `Vendor: ${vuln.vendorProject}` : 'Critical Infrastructure Sectors',
        predictedTime: vuln.dueDate ? `Remediation due: ${vuln.dueDate}` : 'Immediate attention required',
        confidence: 92,
        indicators: [
          vuln.cveID ? `CVE: ${vuln.cveID}` : null,
          vuln.vendorProject ? `Vendor: ${vuln.vendorProject}` : null,
          vuln.product ? `Product: ${vuln.product}` : null,
          vuln.knownRansomwareCampaignUse ? `Ransomware Use: ${vuln.knownRansomwareCampaignUse}` : null
        ].filter(Boolean),
        status: 'active',
        timestamp: vuln.dateAdded ? new Date(vuln.dateAdded).getTime() : Date.now(),
        source: 'cisa',
        raw: vuln
      }));

      source.status = 'connected';
      source.lastFetch = Date.now();
      
      console.log(`CISA: Fetched ${threats.length} threats`);
      return threats;

    } catch (error) {
      console.error('CISA fetch error:', error.message);
      source.status = 'error';
      return this.getCISAFallbackData();
    }
  }

  getCISAFallbackData() {
    
    return [
      {
        id: 'THR-CISA-001',
        title: 'CISA Alert: Critical Infrastructure Vulnerability',
        description: 'CISA Alert AA24-089A: Active exploitation of CVE-2024-21413 in industrial control systems. Immediate patching required.',
        severity: 'critical',
        category: 'Cyber Attack',
        location: 'Critical Infrastructure Sectors - US',
        predictedTime: 'Immediate',
        confidence: 95,
        indicators: ['CVE-2024-21413', 'ICS-CERT Advisory', 'APT Group Activity', 'Industrial Control Systems'],
        status: 'active',
        timestamp: Date.now() - 3600000,
        source: 'cisa'
      },
      {
        id: 'THR-CISA-002',
        title: 'CISA/FBI Joint Ransomware Advisory',
        description: 'Joint advisory on new ransomware variant targeting healthcare sector with data exfiltration capabilities.',
        severity: 'critical',
        category: 'Cyber Attack',
        location: 'Healthcare Sector - US/Canada/UK',
        predictedTime: 'Ongoing campaign',
        confidence: 93,
        indicators: ['Ransomware: LockBit 3.0', 'Initial Access: VPN Exploits', 'Data Exfiltration: Double Extortion'],
        status: 'active',
        timestamp: Date.now() - 7200000,
        source: 'cisa'
      },
      {
        id: 'THR-CISA-003',
        title: 'CISA: KEV Catalog Update',
        description: 'CISA Known Exploited Vulnerabilities Catalog updated with 15 new CVEs being actively exploited in the wild.',
        severity: 'high',
        category: 'Cyber Attack',
        location: 'Federal Agencies - US',
        predictedTime: 'Active exploitation confirmed',
        confidence: 91,
        indicators: ['CVE-2024-XXXX (Multiple)', 'Vendor: Various', 'Patch Deadline: 21 Days'],
        status: 'active',
        timestamp: Date.now() - 10800000,
        source: 'cisa'
      },
      {
        id: 'THR-CISA-004',
        title: 'CISA Alert: Supply Chain Software Compromise',
        description: 'CISA advisory regarding software supply chain compromise affecting multiple federal contractors.',
        severity: 'high',
        category: 'Internal Security',
        location: 'Federal Supply Chain - US',
        predictedTime: 'Under investigation',
        confidence: 88,
        indicators: ['Compromised: CI/CD Pipeline', 'Malicious: Software Update', 'Affected: Multiple Agencies'],
        status: 'monitoring',
        timestamp: Date.now() - 14400000,
        source: 'cisa'
      }
    ];
  }

  mapCVSSSeverity(cvssScore) {
    if (!cvssScore) return 'medium';
    const score = parseFloat(cvssScore);
    if (score >= 9.0) return 'critical';
    if (score >= 7.0) return 'high';
    if (score >= 4.0) return 'medium';
    return 'low';
  }

  // ============================================
  // OpenPhish Integration
  // ============================================
  async fetchOpenPhishData() {
    const source = this.dataSources.find(ds => ds.id === 'openphish');
    if (!source || !source.enabled) return [];

    try {
      console.log('Fetching from OpenPhish...');
      
      const response = await fetch(source.endpoint, {
        headers: {
          'User-Agent': 'Precrime-Threat-Intel/1.0'
        },
        timeout: 10000
      });

      if (!response.ok) {
        throw new Error(`HTTP ${response.status}`);
      }

      const text = await response.text();
      const urls = text.trim().split('\n').filter(u => u.startsWith('http'));
      
      // Group URLs by domain for better threat representation
      const domainMap = {};
      urls.slice(0, 30).forEach(url => {
        try {
          const domain = new URL(url).hostname;
          if (!domainMap[domain]) {
            domainMap[domain] = [];
          }
          domainMap[domain].push(url);
        } catch (e) {}
      });

      const threats = Object.entries(domainMap).slice(0, 10).map(([domain, domainUrls], index) => {
        const targets = this.inferPhishingTarget(domain);
        return {
          id: `THR-PHISH-${index}`,
          title: `Phishing: ${targets.brand || 'Unknown Brand'} Impersonation`,
          description: `Active phishing site detected on ${domain} impersonating ${targets.brand || 'unknown service'}`,
          severity: 'high',
          category: 'Social Engineering',
          location: domain,
          predictedTime: 'Active now',
          confidence: 87,
          indicators: domainUrls.slice(0, 3).map(u => `URL: ${u}`),
          status: 'active',
          timestamp: Date.now(),
          source: 'openphish',
          raw: { domain, urls: domainUrls }
        };
      });

      source.status = 'connected';
      source.lastFetch = Date.now();
      
      console.log(`OpenPhish: Fetched ${threats.length} phishing threats from ${urls.length} URLs`);
      return threats;

    } catch (error) {
      console.error('OpenPhish fetch error:', error.message);
      source.status = 'error';
      return this.getOpenPhishFallbackData();
    }
  }

  getOpenPhishFallbackData() {
    
    return [
      {
        id: 'THR-PHISH-001',
        title: 'Phishing: PayPal Login Impersonation',
        description: 'Active phishing site mimicking PayPal login page to steal credentials and payment information',
        severity: 'high',
        category: 'Social Engineering',
        location: 'secure-paypal-verify.com',
        predictedTime: 'Active now',
        confidence: 89,
        indicators: ['URL: https://secure-paypal-verify.com/login', 'Target: PayPal', 'Type: Credential Harvesting'],
        status: 'active',
        timestamp: Date.now() - 600000,
        source: 'openphish'
      },
      {
        id: 'THR-PHISH-002',
        title: 'Phishing: Microsoft 365 Credential Theft',
        description: 'Phishing page impersonating Microsoft 365 login to harvest corporate credentials',
        severity: 'high',
        category: 'Social Engineering',
        location: 'microsoft-365-login.net',
        predictedTime: 'Active now',
        confidence: 86,
        indicators: ['URL: https://microsoft-365-login.net/auth', 'Target: Microsoft 365', 'Type: Corporate Phishing'],
        status: 'active',
        timestamp: Date.now() - 1200000,
        source: 'openphish'
      },
      {
        id: 'THR-PHISH-003',
        title: 'Phishing: Banking Portal Spoof',
        description: 'Active phishing campaign targeting multiple banks with convincing login portals',
        severity: 'critical',
        category: 'Social Engineering',
        location: 'banking-secure-portal.org',
        predictedTime: 'Active now',
        confidence: 91,
        indicators: ['URL: https://banking-secure-portal.org/signin', 'Target: Multiple Banks', 'Type: Financial Fraud'],
        status: 'active',
        timestamp: Date.now() - 1800000,
        source: 'openphish'
      },
      {
        id: 'THR-PHISH-004',
        title: 'Phishing: Apple ID Account Verification',
        description: 'Phishing page claiming Apple ID account lock requiring credential verification',
        severity: 'medium',
        category: 'Social Engineering',
        location: 'appleid-verify-account.com',
        predictedTime: 'Active now',
        confidence: 84,
        indicators: ['URL: https://appleid-verify-account.com/verify', 'Target: Apple ID', 'Type: Account Hijacking'],
        status: 'active',
        timestamp: Date.now() - 2400000,
        source: 'openphish'
      }
    ];
  }

  inferPhishingTarget(domain) {
    const domainLower = domain.toLowerCase();
    const brands = [
      { keywords: ['paypal', 'paypa1'], brand: 'PayPal' },
      { keywords: ['microsoft', 'outlook', '365', 'office'], brand: 'Microsoft' },
      { keywords: ['apple', 'icloud', 'appleid'], brand: 'Apple' },
      { keywords: ['amazon', 'aws'], brand: 'Amazon' },
      { keywords: ['google', 'gmail', 'drive'], brand: 'Google' },
      { keywords: ['facebook', 'fb', 'meta'], brand: 'Facebook/Meta' },
      { keywords: ['netflix'], brand: 'Netflix' },
      { keywords: ['bank', 'chase', 'wells', 'boa'], brand: 'Banking' },
      { keywords: ['crypto', 'binance', 'coinbase'], brand: 'Cryptocurrency' }
    ];
    
    for (const b of brands) {
      if (b.keywords.some(k => domainLower.includes(k))) {
        return { brand: b.brand };
      }
    }
    return { brand: null };
  }

  // ============================================
  // USGS Earthquake Integration
  // ============================================
  async fetchUSGSData() {
    const source = this.dataSources.find(ds => ds.id === 'usgs');
    if (!source || !source.enabled) return [];

    try {
      console.log('Fetching from USGS Earthquake...');
      const response = await fetch(source.endpoint, {
        headers: { 'User-Agent': 'Precrime-Threat-Intel/1.0' },
        timeout: 15000
      });

      if (!response.ok) throw new Error(`HTTP ${response.status}`);

      const data = await response.json();
      const features = data.features || [];

      const threats = features.slice(0, 15).map((f, index) => {
        const props = f.properties;
        const coords = f.geometry?.coordinates || [];
        const mag = props.mag || 0;
        return {
          id: `THR-USGS-${props.code || index}`,
          title: `Earthquake M${mag.toFixed(1)} — ${props.place || 'Unknown'}`,
          description: props.title || `Magnitude ${mag} earthquake detected`,
          severity: mag >= 7 ? 'critical' : mag >= 5 ? 'high' : mag >= 3 ? 'medium' : 'low',
          category: 'Natural Disaster',
          location: props.place || `${coords[1]?.toFixed(2)}, ${coords[0]?.toFixed(2)}`,
          predictedTime: props.time ? new Date(props.time).toISOString() : 'Recent',
          confidence: 99,
          indicators: [
            `Magnitude: ${mag.toFixed(1)}`,
            `Depth: ${(coords[2] || 0).toFixed(1)} km`,
            props.tsunami ? 'Tsunami Warning: YES' : 'Tsunami: No',
            `Alert: ${props.alert || 'none'}`
          ],
          status: 'active',
          timestamp: props.time || Date.now(),
          source: 'usgs',
          latitude: coords[1] ?? null,
          longitude: coords[0] ?? null,
          raw: f
        };
      });

      source.status = 'connected';
      source.lastFetch = Date.now();
      console.log(`USGS: Fetched ${threats.length} earthquakes`);
      return threats;

    } catch (error) {
      console.error('USGS fetch error:', error.message);
      source.status = 'error';
      return this.getUSGSFallbackData();
    }
  }

  getUSGSFallbackData() {
    return [
      {
        id: 'THR-USGS-001',
        title: 'Earthquake M6.2 — 45km SW of Tonga',
        description: 'Magnitude 6.2 earthquake detected in the South Pacific near Tonga',
        severity: 'high',
        category: 'Natural Disaster',
        location: '45km SW of Tonga',
        predictedTime: 'Detected via seismograph',
        confidence: 99,
        indicators: ['Magnitude: 6.2', 'Depth: 33.0 km', 'Tsunami: No', 'Alert: yellow'],
        status: 'active',
        timestamp: Date.now() - 1800000,
        source: 'usgs',
        latitude: -21.18,
        longitude: -175.38
      }
    ];
  }

  // ============================================
  // GDACS Integration
  // ============================================
  async fetchGDACSData() {
    const source = this.dataSources.find(ds => ds.id === 'gdacs');
    if (!source || !source.enabled) return [];

    try {
      console.log('Fetching from GDACS...');
      const response = await fetch('https://www.gdacs.org/gdacsapi/api/events/geteventlist/SEARCH?alertlevel=Green;Orange;Red&eventlist=EQ;TC;FL;VO;WF;DR&limit=15', {
        headers: { 'Accept': 'application/json', 'User-Agent': 'Precrime-Threat-Intel/1.0' },
        timeout: 15000
      });

      if (!response.ok) throw new Error(`HTTP ${response.status}`);

      const data = await response.json();
      const events = data.features || [];

      const threats = events.slice(0, 15).map((f, index) => {
        const props = f.properties || {};
        const gCoords = f.geometry?.coordinates || [];
        const alertLevel = (props.alertlevel || '').toLowerCase();
        return {
          id: `THR-GDACS-${props.eventid || index}`,
          title: `${props.eventtype || 'Disaster'}: ${props.name || props.country || 'Unknown'}`,
          description: props.description || `${props.eventtype} event — Alert Level: ${props.alertlevel}`,
          severity: alertLevel === 'red' ? 'critical' : alertLevel === 'orange' ? 'high' : 'medium',
          category: 'Natural Disaster',
          location: props.country || props.name || 'Global',
          predictedTime: props.fromdate || 'Ongoing',
          confidence: 90,
          indicators: [
            `Alert: ${props.alertlevel || 'Unknown'}`,
            `Type: ${props.eventtype || 'Unknown'}`,
            props.severity?.value ? `Severity: ${props.severity.value} ${props.severity.unit || ''}` : null,
            props.population?.value ? `Population exposed: ${props.population.value}` : null,
          ].filter(Boolean),
          status: 'active',
          timestamp: props.fromdate ? new Date(props.fromdate).getTime() : Date.now(),
          source: 'gdacs',
          latitude: gCoords[1] ?? props.geo_lat ?? null,
          longitude: gCoords[0] ?? props.geo_lng ?? null,
          raw: f
        };
      });

      source.status = 'connected';
      source.lastFetch = Date.now();
      console.log(`GDACS: Fetched ${threats.length} disaster alerts`);
      return threats;

    } catch (error) {
      console.error('GDACS fetch error:', error.message);
      source.status = 'error';
      return this.getGDACSFallbackData();
    }
  }

  getGDACSFallbackData() {
    return [
      {
        id: 'THR-GDACS-001',
        title: 'Tropical Cyclone: Western Pacific',
        description: 'GDACS Orange Alert — Category 3 tropical cyclone approaching populated coastline',
        severity: 'high',
        category: 'Natural Disaster',
        location: 'Western Pacific',
        predictedTime: 'Ongoing — landfall expected 24h',
        confidence: 90,
        indicators: ['Alert: Orange', 'Type: TC', 'Wind: 185 km/h', 'Population exposed: 2.4M'],
        status: 'active',
        timestamp: Date.now() - 3600000,
        source: 'gdacs',
        latitude: 15.0,
        longitude: 140.0
      }
    ];
  }

  // ============================================
  // ACLED Integration
  // ============================================
  async fetchACLEDData() {
    const source = this.dataSources.find(ds => ds.id === 'acled');
    if (!source || !source.enabled) return [];
    if (!source.apiKey) {
      source.status = 'demo';
      source.statusMessage = 'Free API key required — register at acleddata.com';
      return this.getACLEDFallbackData();
    }

    try {
      console.log('Fetching from ACLED...');
      const url = `${source.endpoint}?key=${source.apiKey}&email=${process.env.ACLED_EMAIL || ''}&limit=15&event_date=${new Date(Date.now() - 7 * 86400000).toISOString().split('T')[0]}|${new Date().toISOString().split('T')[0]}&event_date_where=BETWEEN`;
      const response = await fetch(url, {
        headers: { 'User-Agent': 'Precrime-Threat-Intel/1.0' },
        timeout: 15000
      });

      if (!response.ok) throw new Error(`HTTP ${response.status}`);

      const data = await response.json();
      const events = data.data || [];

      const threats = events.slice(0, 15).map((evt, index) => ({
        id: `THR-ACLED-${evt.data_id || index}`,
        title: `${evt.event_type || 'Conflict Event'}: ${evt.country || 'Unknown'}`,
        description: evt.notes || `${evt.event_type} in ${evt.admin1 || evt.country}`,
        severity: (evt.fatalities && evt.fatalities > 10) ? 'critical' : (evt.fatalities && evt.fatalities > 0) ? 'high' : 'medium',
        category: 'Geopolitical',
        location: [evt.admin1, evt.country].filter(Boolean).join(', ') || 'Unknown',
        predictedTime: evt.event_date || 'Recent',
        confidence: 85,
        indicators: [
          `Type: ${evt.event_type || 'Unknown'}`,
          `Sub-type: ${evt.sub_event_type || 'Unknown'}`,
          evt.fatalities ? `Fatalities: ${evt.fatalities}` : null,
          evt.actor1 ? `Actor: ${evt.actor1}` : null,
        ].filter(Boolean),
        status: 'active',
        timestamp: evt.event_date ? new Date(evt.event_date).getTime() : Date.now(),
        source: 'acled',
        latitude: evt.latitude ? parseFloat(evt.latitude) : null,
        longitude: evt.longitude ? parseFloat(evt.longitude) : null,
        raw: evt
      }));

      source.status = 'connected';
      source.statusMessage = null;
      source.lastFetch = Date.now();
      console.log(`ACLED: Fetched ${threats.length} conflict events`);
      return threats;

    } catch (error) {
      console.error('ACLED fetch error:', error.message);
      source.status = 'error';
      return this.getACLEDFallbackData();
    }
  }

  getACLEDFallbackData() {
    return [
      {
        id: 'THR-ACLED-001',
        title: 'Armed Clash: Eastern Congo',
        description: 'ACLED: Armed clash between militia groups in North Kivu province resulting in civilian displacement',
        severity: 'critical',
        category: 'Geopolitical',
        location: 'North Kivu, Democratic Republic of Congo',
        predictedTime: 'Reported today',
        confidence: 88,
        indicators: ['Type: Battles', 'Sub-type: Armed clash', 'Fatalities: 12', 'Actor: M23 rebels'],
        status: 'active',
        timestamp: Date.now() - 5400000,
        source: 'acled',
        latitude: -1.68,
        longitude: 29.22
      }
    ];
  }

  // ============================================
  // NASA EONET Integration
  // ============================================
  async fetchEONETData() {
    const source = this.dataSources.find(ds => ds.id === 'eonet');
    if (!source || !source.enabled) return [];

    try {
      console.log('Fetching from NASA EONET...');
      const response = await fetch(`${source.endpoint}?status=open&limit=15`, {
        headers: { 'User-Agent': 'Precrime-Threat-Intel/1.0' },
        timeout: 15000
      });

      if (!response.ok) throw new Error(`HTTP ${response.status}`);

      const data = await response.json();
      const events = data.events || [];

      const threats = events.slice(0, 15).map((evt, index) => {
        const cat = evt.categories?.[0]?.title || 'Natural Event';
        const geo = evt.geometry?.[0];
        const coords = geo?.coordinates || [];
        return {
          id: `THR-EONET-${evt.id || index}`,
          title: `${cat}: ${evt.title || 'Unknown Event'}`,
          description: evt.description || `NASA EONET: ${evt.title} — ${cat}`,
          severity: cat.toLowerCase().includes('wildfire') || cat.toLowerCase().includes('volcano') ? 'high' : 'medium',
          category: 'Natural Disaster',
          location: coords.length >= 2 ? `${coords[1].toFixed(2)}, ${coords[0].toFixed(2)}` : 'Global',
          predictedTime: geo?.date || 'Ongoing',
          confidence: 88,
          indicators: [
            `Category: ${cat}`,
            evt.sources?.[0]?.url ? `Source: ${evt.sources[0].id}` : null,
            coords.length >= 2 ? `Lat: ${coords[1].toFixed(2)}, Lon: ${coords[0].toFixed(2)}` : null,
            geo?.date ? `Observed: ${new Date(geo.date).toLocaleDateString()}` : null,
          ].filter(Boolean),
          status: 'active',
          timestamp: geo?.date ? new Date(geo.date).getTime() : Date.now(),
          source: 'eonet',
          latitude: coords.length >= 2 ? coords[1] : null,
          longitude: coords.length >= 2 ? coords[0] : null,
          raw: evt
        };
      });

      source.status = 'connected';
      source.lastFetch = Date.now();
      console.log(`EONET: Fetched ${threats.length} natural events`);
      return threats;

    } catch (error) {
      console.error('EONET fetch error:', error.message);
      source.status = 'error';
      return this.getEONETFallbackData();
    }
  }

  getEONETFallbackData() {
    return [
      {
        id: 'THR-EONET-001',
        title: 'Wildfires: Northern California',
        description: 'NASA EONET: Multiple active wildfire events detected via satellite imagery in Northern California',
        severity: 'high',
        category: 'Natural Disaster',
        location: '39.76, -121.62',
        predictedTime: 'Ongoing',
        confidence: 90,
        indicators: ['Category: Wildfires', 'Source: InciWeb', 'Lat: 39.76, Lon: -121.62', 'Observed: Today'],
        status: 'active',
        timestamp: Date.now() - 7200000,
        source: 'eonet',
        latitude: 39.76,
        longitude: -121.62
      }
    ];
  }

  // ============================================
  // NASA FIRMS Integration
  // ============================================
  async fetchFIRMSData() {
    const source = this.dataSources.find(ds => ds.id === 'firms');
    if (!source || !source.enabled) return [];
    if (!source.apiKey) {
      source.status = 'demo';
      source.statusMessage = 'Free MAP_KEY required — request at firms.modaps.eosdis.nasa.gov';
      return this.getFIRMSFallbackData();
    }

    try {
      console.log('Fetching from NASA FIRMS...');
      const url = `https://firms.modaps.eosdis.nasa.gov/api/country/csv/${source.apiKey}/VIIRS_SNPP_NRT/world/1`;
      const response = await fetch(url, {
        headers: { 'User-Agent': 'Precrime-Threat-Intel/1.0' },
        timeout: 30000
      });

      if (!response.ok) throw new Error(`HTTP ${response.status}`);

      const text = await response.text();
      const lines = text.trim().split('\n');
      if (lines.length < 2) {
        source.status = 'connected';
        source.lastFetch = Date.now();
        return [];
      }

      const headers = lines[0].split(',');
      const latIdx = headers.indexOf('latitude');
      const lonIdx = headers.indexOf('longitude');
      const brIdx = headers.indexOf('bright_ti4');
      const confIdx = headers.indexOf('confidence');
      const dateIdx = headers.indexOf('acq_date');
      const countryIdx = headers.indexOf('country_id');

      const hotspots = lines.slice(1, 101).map(line => {
        const cols = line.split(',');
        return {
          lat: parseFloat(cols[latIdx]),
          lon: parseFloat(cols[lonIdx]),
          brightness: parseFloat(cols[brIdx]) || 0,
          confidence: cols[confIdx] || 'nominal',
          date: cols[dateIdx] || '',
          country: cols[countryIdx] || ''
        };
      });

      // Group by country
      const byCountry = {};
      hotspots.forEach(h => {
        const key = h.country || 'Unknown';
        if (!byCountry[key]) byCountry[key] = [];
        byCountry[key].push(h);
      });

      const threats = Object.entries(byCountry).slice(0, 12).map(([country, spots], index) => {
        const avgBright = spots.reduce((s, h) => s + h.brightness, 0) / spots.length;
        return {
          id: `THR-FIRMS-${index}`,
          title: `Active Fires: ${country} (${spots.length} hotspots)`,
          description: `NASA FIRMS: ${spots.length} fire hotspots detected in ${country} via VIIRS satellite`,
          severity: spots.length > 20 ? 'critical' : spots.length > 5 ? 'high' : 'medium',
          category: 'Natural Disaster',
          location: `${country} — ${spots[0].lat.toFixed(2)}, ${spots[0].lon.toFixed(2)}`,
          predictedTime: spots[0].date || 'Last 24h',
          confidence: 92,
          indicators: [
            `Hotspots: ${spots.length}`,
            `Avg brightness: ${avgBright.toFixed(0)}K`,
            `Region: ${country}`,
            `Satellite: VIIRS SNPP`
          ],
          status: 'active',
          timestamp: Date.now(),
          source: 'firms',
          latitude: spots[0].lat || null,
          longitude: spots[0].lon || null,
          raw: { country, count: spots.length }
        };
      });

      source.status = 'connected';
      source.statusMessage = null;
      source.lastFetch = Date.now();
      console.log(`FIRMS: Fetched ${threats.length} fire regions from ${hotspots.length} hotspots`);
      return threats;

    } catch (error) {
      console.error('FIRMS fetch error:', error.message);
      source.status = 'error';
      return this.getFIRMSFallbackData();
    }
  }

  getFIRMSFallbackData() {
    return [
      {
        id: 'THR-FIRMS-001',
        title: 'Active Fires: Brazil (47 hotspots)',
        description: 'NASA FIRMS: 47 fire hotspots detected in Brazil via VIIRS satellite',
        severity: 'high',
        category: 'Natural Disaster',
        location: 'Brazil — -12.97, -52.33',
        predictedTime: 'Last 24h',
        confidence: 92,
        indicators: ['Hotspots: 47', 'Avg brightness: 330K', 'Region: Brazil', 'Satellite: VIIRS SNPP'],
        status: 'active',
        timestamp: Date.now() - 3600000,
        source: 'firms',
        latitude: -12.97,
        longitude: -52.33
      }
    ];
  }

  // ============================================
  // ReliefWeb Integration
  // ============================================
  async fetchReliefWebData() {
    const source = this.dataSources.find(ds => ds.id === 'reliefweb');
    if (!source || !source.enabled) return [];
    if (!source.apiKey) {
      source.status = 'demo';
      source.statusMessage = 'Registered appname required — request at apidoc.reliefweb.int';
      return this.getReliefWebFallbackData();
    }

    try {
      console.log('Fetching from ReliefWeb...');
      const url = `${source.endpoint}?appname=${encodeURIComponent(source.apiKey)}&limit=15&preset=latest&fields[include][]=title&fields[include][]=body&fields[include][]=date.created&fields[include][]=country.name&fields[include][]=disaster.name&fields[include][]=disaster_type.name&fields[include][]=primary_country.name`;
      const response = await fetch(url, {
        headers: { 'User-Agent': 'Precrime-Threat-Intel/1.0' },
        timeout: 15000
      });

      if (!response.ok) throw new Error(`HTTP ${response.status}`);

      const data = await response.json();
      const reports = data.data || [];

      const threats = reports.slice(0, 15).map((r, index) => {
        const fields = r.fields || {};
        const disasterTypes = (fields['disaster_type'] || []).map(d => d.name).join(', ');
        const countries = (fields['country'] || []).map(c => c.name).join(', ');
        return {
          id: `THR-RW-${r.id || index}`,
          title: fields.title || 'ReliefWeb Report',
          description: (fields.body || '').replace(/<[^>]*>/g, '').substring(0, 200) || 'Humanitarian situation report',
          severity: disasterTypes.toLowerCase().includes('earthquake') || disasterTypes.toLowerCase().includes('conflict') ? 'high' : 'medium',
          category: disasterTypes.toLowerCase().includes('conflict') || disasterTypes.toLowerCase().includes('violence') ? 'Geopolitical' : 'Natural Disaster',
          location: fields['primary_country']?.name || countries || 'Global',
          predictedTime: fields['date']?.created || 'Recent report',
          confidence: 82,
          indicators: [
            disasterTypes ? `Type: ${disasterTypes}` : null,
            countries ? `Countries: ${countries}` : null,
            fields['disaster'] ? `Disaster: ${(fields['disaster'] || []).map(d => d.name).join(', ')}` : null,
          ].filter(Boolean),
          status: 'active',
          timestamp: fields['date']?.created ? new Date(fields['date'].created).getTime() : Date.now(),
          source: 'reliefweb',
          raw: r
        };
      });

      source.status = 'connected';
      source.lastFetch = Date.now();
      console.log(`ReliefWeb: Fetched ${threats.length} reports`);
      return threats;

    } catch (error) {
      console.error('ReliefWeb fetch error:', error.message);
      source.status = 'error';
      return this.getReliefWebFallbackData();
    }
  }

  getReliefWebFallbackData() {
    return [
      {
        id: 'THR-RW-001',
        title: 'Situation Report: Sudan Conflict — Humanitarian Crisis Update',
        description: 'ReliefWeb: Ongoing armed conflict in Sudan continues to displace millions with severe food insecurity',
        severity: 'high',
        category: 'Geopolitical',
        location: 'Sudan',
        predictedTime: 'Latest report',
        confidence: 85,
        indicators: ['Type: Conflict', 'Countries: Sudan', 'Disaster: Armed Conflict'],
        status: 'active',
        timestamp: Date.now() - 7200000,
        source: 'reliefweb'
      }
    ];
  }

  // ============================================
  // GDELT Integration
  // ============================================
  async fetchGDELTData() {
    const source = this.dataSources.find(ds => ds.id === 'gdelt');
    if (!source || !source.enabled) return [];

    try {
      console.log('Fetching from GDELT...');
      const query = encodeURIComponent('conflict OR attack OR disaster OR earthquake OR flood');
      const url = `${source.endpoint}?query=${query}&mode=ArtList&maxrecords=15&format=json&timespan=1d`;
      const response = await fetch(url, {
        headers: { 'User-Agent': 'Precrime-Threat-Intel/1.0' },
        timeout: 20000
      });

      if (!response.ok) throw new Error(`HTTP ${response.status}`);

      const text = await response.text();
      let data;
      try {
        data = JSON.parse(text);
      } catch {
        throw new Error('Rate limited — GDELT returned non-JSON response');
      }
      const articles = data.articles || [];

      const threats = articles.slice(0, 15).map((art, index) => {
        const titleLower = (art.title || '').toLowerCase();
        let category = 'Geopolitical';
        let severity = 'medium';
        if (titleLower.match(/earthquake|flood|hurricane|tornado|wildfire|tsunami/)) {
          category = 'Natural Disaster';
          severity = 'high';
        } else if (titleLower.match(/attack|bomb|terror|shoot|kill|war/)) {
          category = 'Geopolitical';
          severity = 'critical';
        } else if (titleLower.match(/protest|riot|unrest|demonstration/)) {
          category = 'Geopolitical';
          severity = 'medium';
        }

        return {
          id: `THR-GDELT-${index}`,
          title: art.title || 'GDELT Media Event',
          description: art.title || 'Global media-reported event from GDELT',
          severity,
          category,
          location: art.sourcecountry || 'Global',
          predictedTime: art.seendate || 'Recent',
          confidence: 70,
          indicators: [
            `Source: ${art.domain || 'Unknown'}`,
            art.sourcecountry ? `Country: ${art.sourcecountry}` : null,
            art.language ? `Language: ${art.language}` : null,
            art.socialimage ? 'Has media' : null,
          ].filter(Boolean),
          status: 'active',
          timestamp: art.seendate ? new Date(art.seendate.replace(/(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z/, '$1-$2-$3T$4:$5:$6Z')).getTime() : Date.now(),
          source: 'gdelt',
          raw: art
        };
      });

      source.status = 'connected';
      source.lastFetch = Date.now();
      console.log(`GDELT: Fetched ${threats.length} events`);
      return threats;

    } catch (error) {
      console.error('GDELT fetch error:', error.message);
      source.status = 'error';
      return this.getGDELTFallbackData();
    }
  }

  getGDELTFallbackData() {
    return [
      {
        id: 'THR-GDELT-001',
        title: 'Multiple media reports: Large-scale protests erupt in capital city',
        description: 'GDELT: Global media tracking significant protest activity with potential for escalation',
        severity: 'medium',
        category: 'Geopolitical',
        location: 'Global',
        predictedTime: 'Last 15 minutes',
        confidence: 72,
        indicators: ['Source: Multiple outlets', 'Type: Protest', 'Language: English', 'Has media'],
        status: 'active',
        timestamp: Date.now() - 900000,
        source: 'gdelt'
      }
    ];
  }

  // ============================================
  // Aggregate all enabled data sources
  // ============================================
  async fetchAllThreats() {
    if (threatCache.length > 0 && lastCacheUpdate && (Date.now() - lastCacheUpdate) < CACHE_TTL) {
      console.log('Returning cached threats');
      return threatCache;
    }

    console.log('Fetching fresh threat data from all sources...');
    
    const allThreats = [];
    
    const fetchPromises = [
      this.fetchMISPData(),
      this.fetchLevelBlueData(),
      this.fetchShadowServerData(),
      this.fetchCISAData(),
      this.fetchOpenPhishData(),
      this.fetchUSGSData(),
      this.fetchGDACSData(),
      this.fetchACLEDData(),
      this.fetchEONETData(),
      this.fetchFIRMSData(),
      this.fetchReliefWebData(),
      this.fetchGDELTData(),
    ];
    
    const results = await Promise.allSettled(fetchPromises);
    
    results.forEach((result) => {
      if (result.status === 'fulfilled' && result.value.length > 0) {
        allThreats.push(...result.value);
      }
    });
    
    // Sort by timestamp (newest first)
    allThreats.sort((a, b) => b.timestamp - a.timestamp);
    
    threatCache = allThreats;
    lastCacheUpdate = Date.now();
    
    console.log(`Total threats fetched: ${allThreats.length}`);
    return allThreats;
  }

  // ============================================
  // Analytics & Metrics
  // ============================================
  calculateRiskMetrics(threats) {
    const categories = {
      'Cyber Attack': threats.filter(t => t.category === 'Cyber Attack'),
      'Internal Security': threats.filter(t => t.category === 'Internal Security'),
      'Financial': threats.filter(t => t.category === 'Financial'),
      'Logistics': threats.filter(t => t.category === 'Logistics'),
      'Social Engineering': threats.filter(t => t.category === 'Social Engineering'),
      'Natural Disaster': threats.filter(t => t.category === 'Natural Disaster'),
      'Geopolitical': threats.filter(t => t.category === 'Geopolitical'),
    };

    const avgConfidence = (threatList) => 
      threatList.length > 0
        ? threatList.reduce((sum, t) => sum + (t.confidence || 50), 0) / threatList.length
        : 0;

    const criticalCount = threats.filter(t => t.severity === 'critical').length;
    const highCount = threats.filter(t => t.severity === 'high').length;

    return [
      { 
        name: 'Cyber Risk', 
        value: Math.min(100, Math.round(avgConfidence(categories['Cyber Attack']) * 0.8 + criticalCount * 3)), 
        trend: criticalCount > 3 ? 'up' : 'stable', 
        change: criticalCount > 3 ? 15 : 0 
      },
      { 
        name: 'Social Engineering', 
        value: Math.min(100, Math.round(avgConfidence(categories['Social Engineering']) * 0.9 + highCount * 2)), 
        trend: categories['Social Engineering'].length > 2 ? 'up' : 'stable', 
        change: categories['Social Engineering'].length > 2 ? 12 : 0 
      },
      { 
        name: 'Operational', 
        value: Math.min(100, Math.round(avgConfidence(categories['Internal Security']) * 0.6)), 
        trend: 'stable', 
        change: 0 
      },
      { 
        name: 'Financial', 
        value: Math.min(100, Math.round(avgConfidence(categories['Financial']) * 0.7 + highCount * 2)), 
        trend: categories['Financial'].length > 0 ? 'up' : 'down', 
        change: categories['Financial'].length > 0 ? 8 : -2 
      },
      {
        name: 'Natural Disaster',
        value: Math.min(100, Math.round(avgConfidence(categories['Natural Disaster']) * 0.7 + categories['Natural Disaster'].length * 3)),
        trend: categories['Natural Disaster'].length > 5 ? 'up' : 'stable',
        change: categories['Natural Disaster'].length > 5 ? 10 : 0
      },
      {
        name: 'Geopolitical',
        value: Math.min(100, Math.round(avgConfidence(categories['Geopolitical']) * 0.8 + categories['Geopolitical'].length * 2)),
        trend: categories['Geopolitical'].length > 3 ? 'up' : 'stable',
        change: categories['Geopolitical'].length > 3 ? 12 : 0
      },
      {
        name: 'Compliance',
        value: 34,
        trend: 'stable',
        change: 2
      },
      { 
        name: 'Reputation', 
        value: Math.min(100, Math.round(criticalCount * 12)), 
        trend: criticalCount > 3 ? 'up' : 'stable', 
        change: criticalCount > 3 ? 8 : 0 
      }
    ];
  }

  calculateThreatCategories(threats) {
    const categoryMap = {};
    
    threats.forEach(t => {
      if (!categoryMap[t.category]) {
        categoryMap[t.category] = { count: 0, color: this.getCategoryColor(t.category) };
      }
      categoryMap[t.category].count++;
    });

    return Object.entries(categoryMap).map(([name, data]) => ({
      name,
      count: data.count,
      trend: Math.floor(Math.random() * 20) - 5,
      color: data.color
    }));
  }

  getCategoryColor(category) {
    const colors = {
      'Cyber Attack': '#ff0040',
      'Internal Security': '#ffbf00',
      'Financial': '#00ffff',
      'Logistics': '#00ff80',
      'Social Engineering': '#ff6b35',
      'Natural Disaster': '#ff8c00',
      'Geopolitical': '#dc143c',
    };
    return colors[category] || '#00ffff';
  }

  // ============================================
  // Data Source Management
  // ============================================
  getDataSources() {
    return this.dataSources;
  }

  updateDataSource(id, updates) {
    const index = this.dataSources.findIndex(ds => ds.id === id);
    if (index !== -1) {
      this.dataSources[index] = { ...this.dataSources[index], ...updates };

      if (updates.enabled !== undefined || updates.apiKey !== undefined || updates.endpoint !== undefined) {
        threatCache = [];
        lastCacheUpdate = null;
        this.saveConfig();
      }
    }
  }

  clearCache() {
    threatCache = [];
    lastCacheUpdate = null;
  }

  // ============================================
  // Connection Testing
  // ============================================
  async testMISPConnection(url, apiKey) {
    if (!url || !apiKey) return { success: false, message: 'URL and API key required' };
    try {
      const response = await fetch(`${url.replace(/\/$/, '')}/servers/getPyMISPVersion`, {
        headers: { 'Authorization': apiKey },
        timeout: 5000
      });
      if (response.ok) return { success: true, message: 'Connected to MISP' };
      return { success: false, message: `HTTP ${response.status}` };
    } catch (error) {
      return { success: false, message: error.message };
    }
  }

  async testLevelBlueConnection(apiKey) {
    if (!apiKey) return { success: false, message: 'API key required' };
    try {
      const response = await fetch('https://otx.alienvault.com/api/v1/user/', {
        headers: { 'X-OTX-API-KEY': apiKey },
        timeout: 5000
      });
      if (response.ok) return { success: true, message: 'Connected to LevelBlue OTX' };
      return { success: false, message: `HTTP ${response.status}` };
    } catch (error) {
      return { success: false, message: error.message };
    }
  }

  async testShadowServerConnection(apiKey) {
    try {
      const response = await fetch('https://transform.shadowserver.org/api2/reports/list', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ apikey: apiKey || 'demo' }),
        timeout: 5000
      });
      if (response.ok) return { success: true, message: 'Connected to ShadowServer' };
      return { success: false, message: `HTTP ${response.status}` };
    } catch (error) {
      return { success: false, message: error.message };
    }
  }

  async testCISAConnection() {
    try {
      const response = await fetch('https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json', {
        timeout: 5000
      });
      if (response.ok) return { success: true, message: 'Connected to CISA' };
      return { success: false, message: `HTTP ${response.status}` };
    } catch (error) {
      return { success: false, message: error.message };
    }
  }

  async testOpenPhishConnection() {
    try {
      const response = await fetch('https://openphish.com/feed.txt', {
        timeout: 5000
      });
      if (response.ok) return { success: true, message: 'Connected to OpenPhish' };
      return { success: false, message: `HTTP ${response.status}` };
    } catch (error) {
      return { success: false, message: error.message };
    }
  }

  async testUSGSConnection() {
    try {
      const response = await fetch('https://earthquake.usgs.gov/earthquakes/feed/v1.0/summary/all_hour.geojson', { timeout: 5000 });
      if (response.ok) return { success: true, message: 'Connected to USGS Earthquake' };
      return { success: false, message: `HTTP ${response.status}` };
    } catch (error) {
      return { success: false, message: error.message };
    }
  }

  async testGDACSConnection() {
    try {
      const response = await fetch('https://www.gdacs.org/gdacsapi/api/events/geteventlist/SEARCH?limit=1', {
        headers: { 'Accept': 'application/json' },
        timeout: 10000
      });
      if (response.ok) return { success: true, message: 'Connected to GDACS' };
      return { success: false, message: `HTTP ${response.status}` };
    } catch (error) {
      return { success: false, message: error.message };
    }
  }

  async testACLEDConnection(apiKey) {
    if (!apiKey) return { success: false, message: 'API key required — register free at acleddata.com' };
    try {
      const response = await fetch(`https://api.acleddata.com/acled/read?key=${apiKey}&limit=1`, { timeout: 5000 });
      if (response.ok) return { success: true, message: 'Connected to ACLED' };
      return { success: false, message: `HTTP ${response.status}` };
    } catch (error) {
      return { success: false, message: error.message };
    }
  }

  async testEONETConnection() {
    try {
      const response = await fetch('https://eonet.gsfc.nasa.gov/api/v3/events?limit=1', { timeout: 5000 });
      if (response.ok) return { success: true, message: 'Connected to NASA EONET' };
      return { success: false, message: `HTTP ${response.status}` };
    } catch (error) {
      return { success: false, message: error.message };
    }
  }

  async testFIRMSConnection(apiKey) {
    if (!apiKey) return { success: false, message: 'MAP_KEY required — request free at firms.modaps.eosdis.nasa.gov' };
    try {
      const response = await fetch(`https://firms.modaps.eosdis.nasa.gov/api/country/csv/${apiKey}/VIIRS_SNPP_NRT/USA/1`, { timeout: 10000 });
      if (response.ok) return { success: true, message: 'Connected to NASA FIRMS' };
      return { success: false, message: `HTTP ${response.status}` };
    } catch (error) {
      return { success: false, message: error.message };
    }
  }

  async testReliefWebConnection(apiKey) {
    if (!apiKey) return { success: false, message: 'Registered appname required — request at apidoc.reliefweb.int' };
    try {
      const response = await fetch(`https://api.reliefweb.int/v2/reports?appname=${encodeURIComponent(apiKey)}&limit=1`, { timeout: 5000 });
      if (response.ok) return { success: true, message: 'Connected to ReliefWeb' };
      return { success: false, message: `HTTP ${response.status}` };
    } catch (error) {
      return { success: false, message: error.message };
    }
  }

  async testGDELTConnection() {
    try {
      const response = await fetch('https://api.gdeltproject.org/api/v2/doc/doc?query=test&mode=ArtList&maxrecords=1&format=json', { timeout: 15000 });
      if (response.ok) return { success: true, message: 'Connected to GDELT' };
      return { success: false, message: `HTTP ${response.status}` };
    } catch (error) {
      return { success: false, message: error.message };
    }
  }
}

module.exports = ThreatDataService;
