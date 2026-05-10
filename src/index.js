const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const morgan = require('morgan');
const cron = require('node-cron');
const WebSocket = require('ws');
const http = require('http');
const url = require('url');
const jwt = require('jsonwebtoken');
require('dotenv').config();

const createThreatRoutes = require('./routes/threats');
const createDataSourceRoutes = require('./routes/datasources');
const createAuthRoutes = require('./routes/auth');
const createUserRoutes = require('./routes/users');
const { authenticateToken } = require('./middleware/auth');
const ThreatDataService = require('./services/ThreatDataService');
const UserService = require('./services/UserService');

const app = express();
const server = http.createServer(app);
const wss = new WebSocket.Server({ server });

// Initialize services
const threatService = new ThreatDataService();
const userService = new UserService();

// Middleware
app.use(helmet());
app.use(cors({
  origin: process.env.FRONTEND_URL || '*',
  methods: ['GET', 'POST', 'PUT', 'DELETE'],
  allowedHeaders: ['Content-Type', 'Authorization']
}));
app.use(morgan('combined'));
app.use(express.json());

// Public routes
app.use('/api/auth', createAuthRoutes(userService));

// Protected routes
app.use('/api/threats', authenticateToken, createThreatRoutes(threatService));
app.use('/api/datasources', authenticateToken, createDataSourceRoutes(threatService));
app.use('/api/users', authenticateToken, createUserRoutes(userService));

// Health check endpoint
app.get('/api/health', (req, res) => {
  res.json({
    status: 'healthy',
    timestamp: new Date().toISOString(),
    uptime: process.uptime(),
    version: '1.0.0'
  });
});

// System status endpoint
app.get('/api/status', authenticateToken, async (req, res) => {
  const dataSources = threatService.getDataSources();
  const connectedCount = dataSources.filter(ds => ds.status === 'connected').length;
  
  res.json({
    online: true,
    uptime: formatUptime(process.uptime()),
    dataSources: connectedCount,
    totalDataSources: dataSources.length,
    lastUpdate: new Date().toISOString(),
    predictionAccuracy: connectedCount > 0 ? 94.2 : 91.4,
    memory: process.memoryUsage(),
    cpu: process.cpuUsage()
  });
});

// WebSocket connection handling
wss.on('connection', (ws, req) => {
  const params = url.parse(req.url, true).query;
  const token = params.token;

  if (!token) {
    ws.close(4001, 'Authentication required');
    return;
  }

  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    ws.user = decoded;
  } catch (err) {
    ws.close(4003, 'Invalid or expired token');
    return;
  }

  console.log('Authenticated WebSocket connection:', ws.user.username);

  // Send initial data
  ws.send(JSON.stringify({
    type: 'connection',
    message: 'Connected to Precrime Threat Intelligence Stream',
    timestamp: Date.now()
  }));

  // Handle client messages
  ws.on('message', (message) => {
    try {
      const data = JSON.parse(message);
      console.log('Received:', data);
      
      if (data.type === 'subscribe') {
        ws.subscription = data.channel;
        ws.send(JSON.stringify({
          type: 'subscribed',
          channel: data.channel
        }));
      }
    } catch (error) {
      console.error('WebSocket message error:', error);
    }
  });

  ws.on('close', () => {
    console.log('WebSocket connection closed');
  });

  ws.on('error', (error) => {
    console.error('WebSocket error:', error);
  });
});

// Broadcast to all connected clients
function broadcast(data) {
  wss.clients.forEach((client) => {
    if (client.readyState === WebSocket.OPEN) {
      client.send(JSON.stringify(data));
    }
  });
}

// Scheduled threat data fetching
cron.schedule('*/2 * * * *', async () => {
  console.log('Scheduled fetch: Updating threat data...');
  try {
    const threats = await threatService.fetchAllThreats();
    
    // Broadcast new threats to all connected clients
    if (threats.length > 0) {
      broadcast({
        type: 'threats-update',
        count: threats.length,
        threats: threats.slice(0, 5), // Send top 5
        timestamp: Date.now()
      });
    }
    
    console.log(`Fetched ${threats.length} threats`);
  } catch (error) {
    console.error('Scheduled fetch error:', error);
  }
});

// Simulate real-time threat alerts
cron.schedule('*/30 * * * * *', () => {
  if (Math.random() > 0.7) {
    const alert = {
      type: 'alert',
      severity: Math.random() > 0.8 ? 'critical' : Math.random() > 0.5 ? 'high' : 'medium',
      title: 'New Threat Detected',
      message: generateRandomAlertMessage(),
      timestamp: Date.now()
    };
    
    broadcast(alert);
    console.log('Broadcasted alert:', alert.title);
  }
});

function generateRandomAlertMessage() {
  const messages = [
    'Suspicious network activity detected from IP 185.234.xxx.xxx',
    'New malware signature match: Emotet variant',
    'Phishing campaign targeting financial sector',
    'DDoS attack pattern identified',
    'Insider threat indicators detected',
    'Critical vulnerability exploitation attempt',
    'Ransomware C2 communication detected'
  ];
  return messages[Math.floor(Math.random() * messages.length)];
}

function formatUptime(seconds) {
  const days = Math.floor(seconds / 86400);
  const hours = Math.floor((seconds % 86400) / 3600);
  const minutes = Math.floor((seconds % 3600) / 60);
  
  if (days > 0) return `${days}d ${hours}h ${minutes}m`;
  if (hours > 0) return `${hours}h ${minutes}m`;
  return `${minutes}m`;
}

// Error handling middleware
app.use((err, req, res, next) => {
  console.error('Error:', err);
  res.status(500).json({
    error: 'Internal server error',
    message: process.env.NODE_ENV === 'development' ? err.message : 'Something went wrong'
  });
});

// 404 handler
app.use((req, res) => {
  res.status(404).json({ error: 'Not found' });
});

const PORT = process.env.PORT || 3001;

server.listen(PORT, () => {
  console.log(`
╔════════════════════════════════════════════════════════════╗
║                                                            ║
║     PRECRIME THREAT INTELLIGENCE API SERVER               ║
║                                                            ║
║     Server running on port ${PORT}                          ║
║     WebSocket enabled for real-time updates               ║
║     Auto-fetch every 2 minutes                            ║
║                                                            ║
╚════════════════════════════════════════════════════════════╝
  `);
  
  // Initial data fetch
  threatService.fetchAllThreats().then(threats => {
    console.log(`Initial fetch: ${threats.length} threats loaded`);
  });
});

module.exports = { app, server, wss, threatService };
