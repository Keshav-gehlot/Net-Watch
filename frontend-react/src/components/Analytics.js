import React, { useState, useEffect } from 'react';
import {
  Box,
  Grid,
  Card,
  CardContent,
  Typography,
  CircularProgress
} from '@mui/material';
import { apiService } from '../services/api';

function Analytics() {
  const [loading, setLoading] = useState(true);
  const [stats, setStats] = useState({
    totalPackets: 0,
    totalBytes: 0,
    threatCount: 0
  });

  useEffect(() => {
    const fetchData = async () => {
      try {
        const packets = await apiService.getPackets();
        const threats = await apiService.getThreats();
        
        setStats({
          totalPackets: packets.length,
          totalBytes: packets.reduce((sum, p) => sum + (p.size || 0), 0),
          threatCount: threats.length
        });
      } catch (error) {
        console.error('Failed to fetch analytics:', error);
      } finally {
        setLoading(false);
      }
    };

    fetchData();
  }, []);

  if (loading) {
    return (
      <Box display="flex" justifyContent="center" alignItems="center" height="400px">
        <CircularProgress />
      </Box>
    );
  }

  return (
    <Box>
      <Typography variant="h4" gutterBottom>
        Analytics Dashboard
      </Typography>
      
      <Grid container spacing={3}>
        <Grid item xs={12} md={4}>
          <Card>
            <CardContent>
              <Typography variant="h6">Total Packets</Typography>
              <Typography variant="h4">{stats.totalPackets}</Typography>
            </CardContent>
          </Card>
        </Grid>
        
        <Grid item xs={12} md={4}>
          <Card>
            <CardContent>
              <Typography variant="h6">Total Bytes</Typography>
              <Typography variant="h4">{stats.totalBytes}</Typography>
            </CardContent>
          </Card>
        </Grid>
        
        <Grid item xs={12} md={4}>
          <Card>
            <CardContent>
              <Typography variant="h6">Threats Detected</Typography>
              <Typography variant="h4">{stats.threatCount}</Typography>
            </CardContent>
          </Card>
        </Grid>
      </Grid>
    </Box>
  );
}

export default Analytics;