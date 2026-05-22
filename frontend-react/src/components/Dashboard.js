import React, { useState, useEffect } from 'react';
import {
  Box,
  Grid,
  Card,
  CardContent,
  Typography,
  Chip,
  List,
  ListItem,
  ListItemText,
  ListItemIcon,
  Avatar,
  useTheme,
  useMediaQuery,
  IconButton,
  Tooltip,
  CircularProgress,
} from '@mui/material';
import {
  Refresh as RefreshIcon,
  Shield as ShieldIcon,
} from '@mui/icons-material';
import { 
  AreaChart, 
  Area, 
  XAxis, 
  YAxis, 
  CartesianGrid, 
  Tooltip as RechartsTooltip, 
  ResponsiveContainer,
  PieChart,
  Pie,
  Cell,
  BarChart,
  Bar,
} from 'recharts';
import { apiService } from '../services/api';
import StatusCards from './StatusCards';

// Mock data for development
const mockTimeSeriesData = Array.from({ length: 24 }, (_, i) => ({
  time: `${i}:00`,
  packets: Math.floor(Math.random() * 1000) + 200,
  threats: Math.floor(Math.random() * 50) + 5,
}));

const mockProtocolData = [
  { name: 'TCP', value: 65, color: '#1976d2' },
  { name: 'UDP', value: 25, color: '#388e3c' },
  { name: 'ICMP', value: 10, color: '#f57c00' },
];

function Dashboard() {
  const theme = useTheme();
  const isMobile = useMediaQuery(theme.breakpoints.down('sm'));
  
  const [dashboardData, setDashboardData] = useState({
    stats: {},
    recentThreats: [],
    status: { status: 'loading' },
    loading: true,
  });
  const [refreshing, setRefreshing] = useState(false);

  // Fetch dashboard data
  const fetchDashboardData = async () => {
    try {
      setRefreshing(true);
      const data = await apiService.getRealTimeStats();
      setDashboardData({ ...data, loading: false });
    } catch (error) {
      console.error('Failed to fetch dashboard data:', error);
      // Use mock data for development
      const mockData = apiService.generateMockData();
      setDashboardData({
        stats: mockData.stats,
        recentThreats: mockData.threats.slice(0, 5),
        status: { status: 'offline', threats: mockData.threats.length, packets: mockData.stats.total_packets },
        loading: false,
      });
    } finally {
      setRefreshing(false);
    }
  };

  useEffect(() => {
    fetchDashboardData();
    const interval = setInterval(fetchDashboardData, 30000); // Refresh every 30 seconds
    
    return () => clearInterval(interval);
  }, []);

  // Status card component
  // Threat severity color
  const getThreatSeverityColor = (severity) => {
    switch (severity?.toLowerCase()) {
      case 'critical': return theme.palette.error.main;
      case 'high': return theme.palette.warning.main;
      case 'medium': return theme.palette.info.main;
      case 'low': return theme.palette.success.main;
      default: return theme.palette.grey[500];
    }
  };

  if (dashboardData.loading) {
    return (
      <Box display="flex" justifyContent="center" alignItems="center" minHeight="400px">
        <CircularProgress size={60} />
      </Box>
    );
  }

  return (
    <Box>
      {/* Header */}
      <Box display="flex" justifyContent="space-between" alignItems="center" mb={3}>
        <Box>
          <Typography variant={isMobile ? "h5" : "h4"} fontWeight="bold" gutterBottom>
            Security Dashboard
          </Typography>
          <Typography variant="body1" color="textSecondary">
            Real-time network monitoring and threat detection
          </Typography>
        </Box>
        <Tooltip title="Refresh Dashboard">
          <IconButton 
            onClick={fetchDashboardData} 
            disabled={refreshing}
            sx={{ bgcolor: 'background.paper', boxShadow: 1 }}
          >
            <RefreshIcon sx={{ 
              animation: refreshing ? 'spin 1s linear infinite' : 'none',
              '@keyframes spin': {
                '0%': { transform: 'rotate(0deg)' },
                '100%': { transform: 'rotate(360deg)' },
              }
            }} />
          </IconButton>
        </Tooltip>
      </Box>

      {/* Status Cards */}
      <StatusCards />

      {/* Charts Section */}
      <Grid container spacing={3} mb={4}>
        {/* Traffic Chart */}
        <Grid item xs={12} lg={8}>
          <Card elevation={2} sx={{ height: 400 }}>
            <CardContent>
              <Typography variant="h6" gutterBottom fontWeight="600">
                Network Traffic (24h)
              </Typography>
              <Box height={320}>
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={mockTimeSeriesData}>
                    <CartesianGrid strokeDasharray="3 3" stroke={theme.palette.divider} />
                    <XAxis 
                      dataKey="time" 
                      stroke={theme.palette.text.secondary}
                      fontSize={12}
                    />
                    <YAxis stroke={theme.palette.text.secondary} fontSize={12} />
                    <RechartsTooltip 
                      contentStyle={{ 
                        backgroundColor: theme.palette.background.paper,
                        border: `1px solid ${theme.palette.divider}`,
                        borderRadius: 8,
                      }}
                    />
                    <Area
                      type="monotone"
                      dataKey="packets"
                      stroke={theme.palette.primary.main}
                      fill={theme.palette.primary.main}
                      fillOpacity={0.3}
                      strokeWidth={2}
                    />
                    <Area
                      type="monotone"
                      dataKey="threats"
                      stroke={theme.palette.error.main}
                      fill={theme.palette.error.main}
                      fillOpacity={0.3}
                      strokeWidth={2}
                    />
                  </AreaChart>
                </ResponsiveContainer>
              </Box>
            </CardContent>
          </Card>
        </Grid>

        {/* Protocol Distribution */}
        <Grid item xs={12} lg={4}>
          <Card elevation={2} sx={{ height: 400 }}>
            <CardContent>
              <Typography variant="h6" gutterBottom fontWeight="600">
                Protocol Distribution
              </Typography>
              <Box height={250}>
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={mockProtocolData}
                      cx="50%"
                      cy="50%"
                      innerRadius={40}
                      outerRadius={80}
                      dataKey="value"
                    >
                      {mockProtocolData.map((entry, index) => (
                        <Cell key={`cell-${index}`} fill={entry.color} />
                      ))}
                    </Pie>
                    <RechartsTooltip />
                  </PieChart>
                </ResponsiveContainer>
              </Box>
              <Box mt={2}>
                {mockProtocolData.map((protocol) => (
                  <Box key={protocol.name} display="flex" alignItems="center" justifyContent="space-between" mb={1}>
                    <Box display="flex" alignItems="center">
                      <Box
                        width={12}
                        height={12}
                        borderRadius="50%"
                        bgcolor={protocol.color}
                        mr={1}
                      />
                      <Typography variant="body2">{protocol.name}</Typography>
                    </Box>
                    <Typography variant="body2" fontWeight="500">
                      {protocol.value}%
                    </Typography>
                  </Box>
                ))}
              </Box>
            </CardContent>
          </Card>
        </Grid>
      </Grid>

      {/* Recent Threats & Top Sources */}
      <Grid container spacing={3}>
        {/* Recent Threats */}
        <Grid item xs={12} md={6}>
          <Card elevation={2}>
            <CardContent>
              <Box display="flex" alignItems="center" justifyContent="space-between" mb={2}>
                <Typography variant="h6" fontWeight="600">
                  Recent Threats
                </Typography>
                <Chip label="Live" color="error" size="small" />
              </Box>
              <List dense>
                {dashboardData.recentThreats.length > 0 ? (
                  dashboardData.recentThreats.map((threat, index) => (
                    <ListItem key={index} sx={{ px: 0 }}>
                      <ListItemIcon>
                        <Avatar 
                          sx={{ 
                            bgcolor: getThreatSeverityColor(threat.severity),
                            width: 32,
                            height: 32,
                          }}
                        >
                          <ShieldIcon fontSize="small" />
                        </Avatar>
                      </ListItemIcon>
                      <ListItemText
                        primary={threat.threat_type?.replace('_', ' ').toUpperCase()}
                        secondary={`${threat.source_ip || 'Unknown'} • ${new Date(threat.timestamp).toLocaleTimeString()}`}
                        primaryTypographyProps={{ fontSize: '0.9rem', fontWeight: 500 }}
                        secondaryTypographyProps={{ fontSize: '0.8rem' }}
                      />
                      <Chip 
                        label={threat.severity || 'medium'} 
                        size="small" 
                        sx={{ 
                          bgcolor: getThreatSeverityColor(threat.severity),
                          color: 'white',
                          fontWeight: 500,
                        }}
                      />
                    </ListItem>
                  ))
                ) : (
                  <ListItem>
                    <ListItemText 
                      primary="No recent threats"
                      secondary="Your network is secure"
                      sx={{ textAlign: 'center', py: 4 }}
                    />
                  </ListItem>
                )}
              </List>
            </CardContent>
          </Card>
        </Grid>

        {/* Top Sources */}
        <Grid item xs={12} md={6}>
          <Card elevation={2}>
            <CardContent>
              <Typography variant="h6" fontWeight="600" gutterBottom>
                Top Traffic Sources
              </Typography>
              <Box height={300}>
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={dashboardData.stats.top_sources || []}>
                    <CartesianGrid strokeDasharray="3 3" stroke={theme.palette.divider} />
                    <XAxis 
                      dataKey="ip" 
                      stroke={theme.palette.text.secondary}
                      fontSize={12}
                      angle={-45}
                      textAnchor="end"
                      height={60}
                    />
                    <YAxis stroke={theme.palette.text.secondary} fontSize={12} />
                    <RechartsTooltip 
                      contentStyle={{ 
                        backgroundColor: theme.palette.background.paper,
                        border: `1px solid ${theme.palette.divider}`,
                        borderRadius: 8,
                      }}
                    />
                    <Bar 
                      dataKey="count" 
                      fill={theme.palette.secondary.main}
                      radius={[4, 4, 0, 0]}
                    />
                  </BarChart>
                </ResponsiveContainer>
              </Box>
            </CardContent>
          </Card>
        </Grid>
      </Grid>
    </Box>
  );
}

export default Dashboard;
