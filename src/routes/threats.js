const express = require('express');
const { requireRole } = require('../middleware/auth');

module.exports = function(threatService) {
const router = express.Router();

// GET /api/threats - Get all threats
router.get('/', async (req, res) => {
  try {
    const { severity, category, limit = 50, offset = 0 } = req.query;
    
    let threats = await threatService.fetchAllThreats();
    
    // Apply filters
    if (severity) {
      threats = threats.filter(t => t.severity === severity);
    }
    if (category) {
      threats = threats.filter(t => t.category === category);
    }
    
    // Apply pagination
    const total = threats.length;
    threats = threats.slice(parseInt(offset), parseInt(offset) + parseInt(limit));
    
    res.json({
      threats,
      pagination: {
        total,
        limit: parseInt(limit),
        offset: parseInt(offset),
        hasMore: total > parseInt(offset) + parseInt(limit)
      },
      timestamp: new Date().toISOString()
    });
  } catch (error) {
    console.error('Error fetching threats:', error);
    res.status(500).json({ error: 'Failed to fetch threats' });
  }
});

// GET /api/threats/stats - Get threat statistics
router.get('/stats', async (req, res) => {
  try {
    const threats = await threatService.fetchAllThreats();
    
    const stats = {
      total: threats.length,
      bySeverity: {
        critical: threats.filter(t => t.severity === 'critical').length,
        high: threats.filter(t => t.severity === 'high').length,
        medium: threats.filter(t => t.severity === 'medium').length,
        low: threats.filter(t => t.severity === 'low').length
      },
      byCategory: threats.reduce((acc, t) => {
        acc[t.category] = (acc[t.category] || 0) + 1;
        return acc;
      }, {}),
      active: threats.filter(t => t.status === 'active').length,
      monitoring: threats.filter(t => t.status === 'monitoring').length,
      mitigated: threats.filter(t => t.status === 'mitigated').length,
      timestamp: new Date().toISOString()
    };
    
    res.json(stats);
  } catch (error) {
    console.error('Error fetching threat stats:', error);
    res.status(500).json({ error: 'Failed to fetch threat statistics' });
  }
});

// GET /api/threats/categories - Get threat categories
router.get('/categories', async (req, res) => {
  try {
    const threats = await threatService.fetchAllThreats();
    const categories = threatService.calculateThreatCategories(threats);
    
    res.json({
      categories,
      timestamp: new Date().toISOString()
    });
  } catch (error) {
    console.error('Error fetching categories:', error);
    res.status(500).json({ error: 'Failed to fetch categories' });
  }
});

// GET /api/threats/metrics - Get risk metrics
router.get('/metrics', async (req, res) => {
  try {
    const threats = await threatService.fetchAllThreats();
    const metrics = threatService.calculateRiskMetrics(threats);
    
    res.json({
      metrics,
      timestamp: new Date().toISOString()
    });
  } catch (error) {
    console.error('Error fetching metrics:', error);
    res.status(500).json({ error: 'Failed to fetch metrics' });
  }
});

// GET /api/threats/:id - Get specific threat
router.get('/:id', async (req, res) => {
  try {
    const threats = await threatService.fetchAllThreats();
    const threat = threats.find(t => t.id === req.params.id);
    
    if (!threat) {
      return res.status(404).json({ error: 'Threat not found' });
    }
    
    res.json(threat);
  } catch (error) {
    console.error('Error fetching threat:', error);
    res.status(500).json({ error: 'Failed to fetch threat' });
  }
});

// POST /api/threats/refresh - Manually refresh threat data
router.post('/refresh', requireRole('admin', 'analyst'), async (req, res) => {
  try {
    console.log('Manual refresh requested');
    const threats = await threatService.fetchAllThreats();
    
    res.json({
      message: 'Threat data refreshed successfully',
      count: threats.length,
      timestamp: new Date().toISOString()
    });
  } catch (error) {
    console.error('Error refreshing threats:', error);
    res.status(500).json({ error: 'Failed to refresh threat data' });
  }
});

return router;
};
