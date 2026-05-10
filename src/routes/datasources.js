const express = require('express');
const { requireRole } = require('../middleware/auth');

module.exports = function(threatService) {
const router = express.Router();

// GET /api/datasources - Get all data sources
router.get('/', (req, res) => {
  try {
    const dataSources = threatService.getDataSources();
    
    // Mask API keys for security
    const sanitizedSources = dataSources.map(ds => ({
      ...ds,
      apiKey: ds.apiKey ? '••••••••' + ds.apiKey.slice(-4) : null,
      url: ds.endpoint || null
    }));
    
    res.json({
      dataSources: sanitizedSources,
      timestamp: new Date().toISOString()
    });
  } catch (error) {
    console.error('Error fetching data sources:', error);
    res.status(500).json({ error: 'Failed to fetch data sources' });
  }
});

// GET /api/datasources/:id - Get specific data source
router.get('/:id', (req, res) => {
  try {
    const dataSources = threatService.getDataSources();
    const source = dataSources.find(ds => ds.id === req.params.id);
    
    if (!source) {
      return res.status(404).json({ error: 'Data source not found' });
    }
    
    const sanitizedSource = {
      ...source,
      apiKey: source.apiKey ? '••••••••' + source.apiKey.slice(-4) : null
    };
    
    res.json(sanitizedSource);
  } catch (error) {
    console.error('Error fetching data source:', error);
    res.status(500).json({ error: 'Failed to fetch data source' });
  }
});

// PUT /api/datasources/:id - Update data source
router.put('/:id', requireRole('admin', 'analyst'), (req, res) => {
  try {
    const { enabled, apiKey, endpoint, refreshInterval } = req.body;
    const updates = {};
    
    if (enabled !== undefined) updates.enabled = enabled;
    if (apiKey !== undefined && !apiKey.startsWith('••••')) updates.apiKey = apiKey;
    if (endpoint !== undefined) updates.endpoint = endpoint;
    if (refreshInterval !== undefined) updates.refreshInterval = refreshInterval;
    
    threatService.updateDataSource(req.params.id, updates);
    
    const dataSources = threatService.getDataSources();
    const updatedSource = dataSources.find(ds => ds.id === req.params.id);
    
    res.json({
      message: 'Data source updated successfully',
      dataSource: {
        ...updatedSource,
        apiKey: updatedSource.apiKey ? '••••••••' + updatedSource.apiKey.slice(-4) : null
      }
    });
  } catch (error) {
    console.error('Error updating data source:', error);
    res.status(500).json({ error: 'Failed to update data source' });
  }
});

// POST /api/datasources/:id/test - Test data source connection
router.post('/:id/test', requireRole('admin', 'analyst'), async (req, res) => {
  try {
    const dataSources = threatService.getDataSources();
    const source = dataSources.find(ds => ds.id === req.params.id);
    
    if (!source) {
      return res.status(404).json({ error: 'Data source not found' });
    }
    
    let testResult = { success: false, message: 'Test not implemented' };
    
    switch (source.id) {
      case 'misp':
        testResult = await threatService.testMISPConnection(source.endpoint, source.apiKey);
        break;
      case 'levelblue':
        testResult = await threatService.testLevelBlueConnection(source.apiKey);
        break;
      case 'shadowserver':
        testResult = await threatService.testShadowServerConnection(source.apiKey);
        break;
      case 'cisa':
        testResult = await threatService.testCISAConnection();
        break;
      case 'openphish':
        testResult = await threatService.testOpenPhishConnection();
        break;
      case 'usgs':
        testResult = await threatService.testUSGSConnection();
        break;
      case 'gdacs':
        testResult = await threatService.testGDACSConnection();
        break;
      case 'acled':
        testResult = await threatService.testACLEDConnection(source.apiKey);
        break;
      case 'eonet':
        testResult = await threatService.testEONETConnection();
        break;
      case 'firms':
        testResult = await threatService.testFIRMSConnection(source.apiKey);
        break;
      case 'reliefweb':
        testResult = await threatService.testReliefWebConnection(source.apiKey);
        break;
      case 'gdelt':
        testResult = await threatService.testGDELTConnection();
        break;
      default:
        testResult = { success: false, message: 'Unknown data source' };
    }
    
    res.json(testResult);
  } catch (error) {
    console.error('Error testing data source:', error);
    res.status(500).json({ 
      success: false, 
      message: 'Connection test failed',
      error: error.message 
    });
  }
});

// GET /api/datasources/status/summary - Get overall data source status
router.get('/status/summary', (req, res) => {
  try {
    const dataSources = threatService.getDataSources();
    
    const summary = {
      total: dataSources.length,
      enabled: dataSources.filter(ds => ds.enabled).length,
      connected: dataSources.filter(ds => ds.status === 'connected').length,
      disconnected: dataSources.filter(ds => ds.status === 'disconnected').length,
      error: dataSources.filter(ds => ds.status === 'error').length,
      sources: dataSources.map(ds => ({
        id: ds.id,
        name: ds.name,
        enabled: ds.enabled,
        status: ds.status,
        lastFetch: ds.lastFetch
      }))
    };
    
    res.json(summary);
  } catch (error) {
    console.error('Error fetching data source status:', error);
    res.status(500).json({ error: 'Failed to fetch data source status' });
  }
});

return router;
};
