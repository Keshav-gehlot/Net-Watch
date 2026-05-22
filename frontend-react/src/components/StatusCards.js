import React, { useState, useEffect } from 'react';
import {
  Box,
  Grid,
  Card,
  CardContent,
  Typography,
  Chip,
  LinearProgress,
  IconButton,
  Tooltip,
} from '@mui/material';
import {
  Wifi as ConnectionIcon,
  Speed as SpeedIcon,
  Security as ProtocolIcon,
  Refresh as RefreshIcon,
  TrendingUp as TrendingUpIcon,
  Warning as WarningIcon,
} from '@mui/icons-material';
import { apiService } from '../services/api';

const StatusCards = () => {
  const [status, setStatus] = useState({
    connection: 'offline',
    packetsPerSec: 0,
    topProtocol: { name: 'None', count: 0 },
    threats: 0,
    uptime: '00:00:00'
  });
  const [loading, setLoading] = useState(false);

  const fetchStatus = async () => {
    setLoading(true);
    try {
      const data = await apiService.getSystemStatus();
      setStatus({
        connection: data.status || 'offline',
        packetsPerSec: data.packets_per_sec || 0,
        topProtocol: data.top_protocol || { name: 'None', count: 0 },
        threats: data.threats || 0,
        uptime: data.uptime || '00:00:00'
      });
    } catch (error) {
      console.error('Failed to fetch status:', error);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchStatus();
    const interval = setInterval(fetchStatus, 5000);
    return () => clearInterval(interval);
  }, []);

  const getConnectionColor = (status) => {
    switch (status) {
      case 'online': return 'success';
      case 'warning': return 'warning';
      case 'offline': return 'error';
      default: return 'default';
    }
  };

  const statusCards = [
    {
      title: 'Connection',
      value: status.connection,
      subtitle: 'Network Monitor',
      icon: <ConnectionIcon />,
      color: getConnectionColor(status.connection),
      trend: null
    },
    {
      title: 'Packets / sec',
      value: status.packetsPerSec.toLocaleString(),
      subtitle: 'Real-time traffic',
      icon: <SpeedIcon />,
      color: status.packetsPerSec > 100 ? 'warning' : 'primary',
      trend: status.packetsPerSec > 0 ? 'up' : null
    },
    {
      title: 'Top Protocol',
      value: status.topProtocol.name,
      subtitle: `${status.topProtocol.count} packets`,
      icon: <ProtocolIcon />,
      color: 'info',
      trend: null
    },
    {
      title: 'Threat Alerts',
      value: status.threats,
      subtitle: 'Active threats detected',
      icon: <WarningIcon />,
      color: status.threats > 0 ? 'error' : 'success',
      trend: status.threats > 0 ? 'up' : null
    }
  ];

  return (
    <Box sx={{ mb: 3 }}>
      <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 2 }}>
        <Typography variant="h6">System Status</Typography>
        <Tooltip title="Refresh Status">
          <IconButton onClick={fetchStatus} disabled={loading} size="small">
            <RefreshIcon />
          </IconButton>
        </Tooltip>
      </Box>
      
      {loading && <LinearProgress sx={{ mb: 2 }} />}
      
      <Grid container spacing={2}>
        {statusCards.map((card, index) => (
          <Grid item xs={12} sm={6} md={3} key={index}>
            <Card 
              sx={{ 
                height: '100%',
                position: 'relative',
                overflow: 'visible',
                '&:hover': {
                  boxShadow: 4,
                  transform: 'translateY(-2px)',
                  transition: 'all 0.2s ease-in-out'
                }
              }}
            >
              <CardContent sx={{ pb: 2 }}>
                <Box sx={{ display: 'flex', alignItems: 'center', mb: 1 }}>
                  <Box 
                    sx={{ 
                      mr: 2, 
                      p: 1, 
                      borderRadius: 1, 
                      bgcolor: `${card.color}.light`,
                      color: `${card.color}.contrastText`,
                      display: 'flex',
                      alignItems: 'center'
                    }}
                  >
                    {card.icon}
                  </Box>
                  {card.trend && (
                    <TrendingUpIcon 
                      sx={{ 
                        fontSize: 16, 
                        color: card.trend === 'up' ? 'error.main' : 'success.main' 
                      }} 
                    />
                  )}
                </Box>
                
                <Typography variant="h6" color="text.secondary" gutterBottom>
                  {card.title}
                </Typography>
                
                <Box sx={{ display: 'flex', alignItems: 'center', mb: 1 }}>
                  <Typography variant="h4" component="div" sx={{ fontWeight: 'bold' }}>
                    {card.value}
                  </Typography>
                  {typeof card.value === 'string' && card.value !== '0' && (
                    <Chip 
                      label={card.value.charAt(0).toUpperCase() + card.value.slice(1)}
                      size="small"
                      color={card.color}
                      sx={{ ml: 1 }}
                    />
                  )}
                </Box>
                
                <Typography variant="body2" color="text.secondary">
                  {card.subtitle}
                </Typography>
              </CardContent>
            </Card>
          </Grid>
        ))}
      </Grid>
    </Box>
  );
};

export default StatusCards;