import React, { useState, useEffect } from 'react';
import {
  Box,
  Card,
  CardContent,
  Typography,
  Button,
  Chip,
  Grid,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  TablePagination,
  IconButton,
  TextField,
  InputAdornment,
  Fab,
  Dialog,
  DialogTitle,
  DialogContent,
  DialogActions,
  FormControl,
  InputLabel,
  Select,
  MenuItem,
  useTheme,
  useMediaQuery,
  Alert,
  Collapse,
  Switch,
  FormControlLabel,
} from '@mui/material';
import {
  PlayArrow as PlayIcon,
  Stop as StopIcon,
  Search as SearchIcon,
  Refresh as RefreshIcon,
  FilterList as FilterIcon,
  Download as DownloadIcon,
  Settings as SettingsIcon,
  Computer as ComputerIcon,
  NetworkCheck as NetworkIcon,
  Speed as SpeedIcon,
  ExpandMore as ExpandMoreIcon,
  ExpandLess as ExpandLessIcon,
} from '@mui/icons-material';
import { apiService } from '../services/api';

const PROTOCOL_COLORS = {
  TCP: '#1976d2',
  UDP: '#388e3c', 
  ICMP: '#f57c00',
  HTTP: '#9c27b0',
  HTTPS: '#673ab7',
  DNS: '#00bcd4',
};

function NetworkMonitor() {
  const theme = useTheme();
  const isMobile = useMediaQuery(theme.breakpoints.down('md'));
  
  const [captureStatus, setCaptureStatus] = useState({
    running: false,
    interface: 'eth0',
    packets_captured: 0,
    filter: '',
  });
  const [packets, setPackets] = useState([]);
  const [filteredPackets, setFilteredPackets] = useState([]);
  const [page, setPage] = useState(0);
  const [rowsPerPage, setRowsPerPage] = useState(10);
  const [searchTerm, setSearchTerm] = useState('');
  const [protocolFilter, setProtocolFilter] = useState('all');
  const [configDialog, setConfigDialog] = useState(false);
  const [captureConfig, setCaptureConfig] = useState({
    interface: 'eth0',
    filter: '',
    promiscuous: true,
  });
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [loading, setLoading] = useState(false);

  // Fetch initial data
  useEffect(() => {
    fetchCaptureStatus();
    fetchPackets();
  }, []);

  // Filter packets based on search and protocol
  useEffect(() => {
    let filtered = packets;
    
    if (searchTerm) {
      filtered = filtered.filter(packet =>
        packet.src_ip?.includes(searchTerm) ||
        packet.dst_ip?.includes(searchTerm) ||
        packet.protocol?.toLowerCase().includes(searchTerm.toLowerCase())
      );
    }
    
    if (protocolFilter !== 'all') {
      filtered = filtered.filter(packet => 
        packet.protocol === protocolFilter
      );
    }
    
    setFilteredPackets(filtered);
    setPage(0); // Reset to first page when filtering
  }, [packets, searchTerm, protocolFilter]);

  const fetchCaptureStatus = async () => {
    try {
      const status = await apiService.getCaptureStatus();
      setCaptureStatus(status);
    } catch (error) {
      console.error('Failed to fetch capture status:', error);
    }
  };

  const fetchPackets = async () => {
    try {
      setLoading(true);
      const packetData = await apiService.getPackets(1000);
      setPackets(packetData);
    } catch (error) {
      console.error('Failed to fetch packets:', error);
      // Use mock data for development
      const mockData = apiService.generateMockData();
      setPackets(mockData.packets);
    } finally {
      setLoading(false);
    }
  };

  const handleStartCapture = async () => {
    try {
      await apiService.startCapture(captureConfig);
      setCaptureStatus({ ...captureStatus, running: true });
      setConfigDialog(false);
    } catch (error) {
      console.error('Failed to start capture:', error);
    }
  };

  const handleStopCapture = async () => {
    try {
      await apiService.stopCapture();
      setCaptureStatus({ ...captureStatus, running: false });
    } catch (error) {
      console.error('Failed to stop capture:', error);
    }
  };

  const handleChangePage = (event, newPage) => {
    setPage(newPage);
  };

  const handleChangeRowsPerPage = (event) => {
    setRowsPerPage(parseInt(event.target.value, 10));
    setPage(0);
  };

  const formatTimestamp = (timestamp) => {
    return new Date(timestamp).toLocaleString();
  };

  const getProtocolChip = (protocol) => (
    <Chip
      label={protocol}
      size="small"
      sx={{
        bgcolor: PROTOCOL_COLORS[protocol] || theme.palette.grey[400],
        color: 'white',
        fontWeight: 500,
        minWidth: 50,
      }}
    />
  );

  // Get unique protocols for filter
  const uniqueProtocols = [...new Set(packets.map(p => p.protocol))].filter(Boolean);

  return (
    <Box>
      {/* Header */}
      <Box display="flex" justifyContent="space-between" alignItems="center" mb={3}>
        <Box>
          <Typography variant={isMobile ? "h5" : "h4"} fontWeight="bold" gutterBottom>
            Network Monitor
          </Typography>
          <Typography variant="body1" color="textSecondary">
            Real-time packet capture and analysis
          </Typography>
        </Box>
      </Box>

      {/* Status Cards */}
      <Grid container spacing={3} mb={3}>
        <Grid item xs={12} sm={6} md={3}>
          <Card elevation={2}>
            <CardContent>
              <Box display="flex" alignItems="center" justify="space-between">
                <Box>
                  <Typography variant="h6" color="textSecondary">
                    Capture Status
                  </Typography>
                  <Chip
                    label={captureStatus.running ? 'Running' : 'Stopped'}
                    color={captureStatus.running ? 'success' : 'default'}
                    icon={captureStatus.running ? <PlayIcon /> : <StopIcon />}
                    sx={{ mt: 1 }}
                  />
                </Box>
                <NetworkIcon sx={{ fontSize: 40, color: 'primary.main' }} />
              </Box>
            </CardContent>
          </Card>
        </Grid>
        
        <Grid item xs={12} sm={6} md={3}>
          <Card elevation={2}>
            <CardContent>
              <Box display="flex" alignItems="center" justify="space-between">
                <Box>
                  <Typography variant="h6" color="textSecondary">
                    Interface
                  </Typography>
                  <Typography variant="h5" fontWeight="bold" color="primary">
                    {captureStatus.interface}
                  </Typography>
                </Box>
                <ComputerIcon sx={{ fontSize: 40, color: 'info.main' }} />
              </Box>
            </CardContent>
          </Card>
        </Grid>
        
        <Grid item xs={12} sm={6} md={3}>
          <Card elevation={2}>
            <CardContent>
              <Box display="flex" alignItems="center" justify="space-between">
                <Box>
                  <Typography variant="h6" color="textSecondary">
                    Packets Captured
                  </Typography>
                  <Typography variant="h5" fontWeight="bold" color="success.main">
                    {filteredPackets.length.toLocaleString()}
                  </Typography>
                </Box>
                <SpeedIcon sx={{ fontSize: 40, color: 'success.main' }} />
              </Box>
            </CardContent>
          </Card>
        </Grid>
        
        <Grid item xs={12} sm={6} md={3}>
          <Card elevation={2}>
            <CardContent>
              <Box display="flex" alignItems="center" justify="space-between">
                <Box>
                  <Typography variant="h6" color="textSecondary">
                    Protocols
                  </Typography>
                  <Typography variant="h5" fontWeight="bold" color="secondary.main">
                    {uniqueProtocols.length}
                  </Typography>
                </Box>
                <FilterIcon sx={{ fontSize: 40, color: 'secondary.main' }} />
              </Box>
            </CardContent>
          </Card>
        </Grid>
      </Grid>

      {/* Controls */}
      <Card elevation={2} sx={{ mb: 3 }}>
        <CardContent>
          <Grid container spacing={2} alignItems="center">
            <Grid item xs={12} md={4}>
              <TextField
                fullWidth
                placeholder="Search packets..."
                value={searchTerm}
                onChange={(e) => setSearchTerm(e.target.value)}
                InputProps={{
                  startAdornment: (
                    <InputAdornment position="start">
                      <SearchIcon />
                    </InputAdornment>
                  ),
                }}
                size="small"
              />
            </Grid>
            
            <Grid item xs={12} md={3}>
              <FormControl fullWidth size="small">
                <InputLabel>Protocol Filter</InputLabel>
                <Select
                  value={protocolFilter}
                  label="Protocol Filter"
                  onChange={(e) => setProtocolFilter(e.target.value)}
                >
                  <MenuItem value="all">All Protocols</MenuItem>
                  {uniqueProtocols.map(protocol => (
                    <MenuItem key={protocol} value={protocol}>
                      {protocol}
                    </MenuItem>
                  ))}
                </Select>
              </FormControl>
            </Grid>
            
            <Grid item xs={12} md={5}>
              <Box display="flex" gap={1} flexWrap="wrap">
                <Button
                  variant={captureStatus.running ? "outlined" : "contained"}
                  color={captureStatus.running ? "error" : "primary"}
                  startIcon={captureStatus.running ? <StopIcon /> : <PlayIcon />}
                  onClick={captureStatus.running ? handleStopCapture : () => setConfigDialog(true)}
                  size="small"
                >
                  {captureStatus.running ? 'Stop' : 'Start'} Capture
                </Button>
                
                <IconButton 
                  onClick={fetchPackets} 
                  color="primary" 
                  size="small"
                  disabled={loading}
                >
                  <RefreshIcon />
                </IconButton>
                
                <IconButton color="primary" size="small">
                  <DownloadIcon />
                </IconButton>
              </Box>
            </Grid>
          </Grid>
        </CardContent>
      </Card>

      {/* Packets Table */}
      <Card elevation={2}>
        <CardContent sx={{ p: 0 }}>
          <TableContainer>
            <Table size={isMobile ? "small" : "medium"}>
              <TableHead>
                <TableRow sx={{ bgcolor: 'background.default' }}>
                  <TableCell><strong>Timestamp</strong></TableCell>
                  <TableCell><strong>Source IP</strong></TableCell>
                  <TableCell><strong>Destination IP</strong></TableCell>
                  <TableCell><strong>Protocol</strong></TableCell>
                  {!isMobile && <TableCell><strong>Src Port</strong></TableCell>}
                  {!isMobile && <TableCell><strong>Dst Port</strong></TableCell>}
                  <TableCell><strong>Size</strong></TableCell>
                </TableRow>
              </TableHead>
              <TableBody>
                {filteredPackets
                  .slice(page * rowsPerPage, page * rowsPerPage + rowsPerPage)
                  .map((packet, index) => (
                    <TableRow 
                      key={packet.id || index}
                      hover
                      sx={{ '&:nth-of-type(odd)': { bgcolor: 'action.hover' } }}
                    >
                      <TableCell>
                        <Typography variant="body2" color="textSecondary">
                          {formatTimestamp(packet.timestamp)}
                        </Typography>
                      </TableCell>
                      <TableCell>
                        <Typography variant="body2" fontFamily="monospace">
                          {packet.src_ip}
                        </Typography>
                      </TableCell>
                      <TableCell>
                        <Typography variant="body2" fontFamily="monospace">
                          {packet.dst_ip}
                        </Typography>
                      </TableCell>
                      <TableCell>
                        {getProtocolChip(packet.protocol)}
                      </TableCell>
                      {!isMobile && (
                        <TableCell>
                          <Typography variant="body2" fontFamily="monospace">
                            {packet.src_port}
                          </Typography>
                        </TableCell>
                      )}
                      {!isMobile && (
                        <TableCell>
                          <Typography variant="body2" fontFamily="monospace">
                            {packet.dst_port}
                          </Typography>
                        </TableCell>
                      )}
                      <TableCell>
                        <Typography variant="body2">
                          {packet.size} bytes
                        </Typography>
                      </TableCell>
                    </TableRow>
                  ))}
              </TableBody>
            </Table>
          </TableContainer>
          
          <TablePagination
            rowsPerPageOptions={[5, 10, 25, 50]}
            component="div"
            count={filteredPackets.length}
            rowsPerPage={rowsPerPage}
            page={page}
            onPageChange={handleChangePage}
            onRowsPerPageChange={handleChangeRowsPerPage}
          />
        </CardContent>
      </Card>

      {/* Capture Configuration Dialog */}
      <Dialog 
        open={configDialog} 
        onClose={() => setConfigDialog(false)}
        maxWidth="sm"
        fullWidth
        fullScreen={isMobile}
      >
        <DialogTitle>
          <Box display="flex" alignItems="center" gap={1}>
            <SettingsIcon />
            Configure Packet Capture
          </Box>
        </DialogTitle>
        <DialogContent>
          <Box mt={2}>
            <TextField
              fullWidth
              label="Network Interface"
              value={captureConfig.interface}
              onChange={(e) => setCaptureConfig({ ...captureConfig, interface: e.target.value })}
              margin="normal"
              helperText="Network interface to capture from (e.g., eth0, wlan0)"
            />
            
            <TextField
              fullWidth
              label="Capture Filter"
              value={captureConfig.filter}
              onChange={(e) => setCaptureConfig({ ...captureConfig, filter: e.target.value })}
              margin="normal"
              placeholder="e.g., tcp port 80"
              helperText="BPF filter expression (optional)"
            />
            
            <Box mt={2}>
              <Button
                variant="text"
                onClick={() => setShowAdvanced(!showAdvanced)}
                startIcon={showAdvanced ? <ExpandLessIcon /> : <ExpandMoreIcon />}
              >
                Advanced Options
              </Button>
            </Box>
            
            <Collapse in={showAdvanced}>
              <Box mt={2}>
                <FormControlLabel
                  control={
                    <Switch
                      checked={captureConfig.promiscuous}
                      onChange={(e) => setCaptureConfig({ ...captureConfig, promiscuous: e.target.checked })}
                    />
                  }
                  label="Promiscuous Mode"
                />
                <Typography variant="body2" color="textSecondary">
                  Capture all packets on the network segment
                </Typography>
              </Box>
            </Collapse>
            
            {!captureStatus.running && (
              <Alert severity="warning" sx={{ mt: 2 }}>
                Administrator privileges may be required for packet capture
              </Alert>
            )}
          </Box>
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setConfigDialog(false)}>Cancel</Button>
          <Button 
            variant="contained" 
            onClick={handleStartCapture}
            startIcon={<PlayIcon />}
          >
            Start Capture
          </Button>
        </DialogActions>
      </Dialog>

      {/* Floating Action Button for mobile */}
      {isMobile && (
        <Fab
          color="primary"
          sx={{ position: 'fixed', bottom: 16, right: 16 }}
          onClick={captureStatus.running ? handleStopCapture : () => setConfigDialog(true)}
        >
          {captureStatus.running ? <StopIcon /> : <PlayIcon />}
        </Fab>
      )}
    </Box>
  );
}

export default NetworkMonitor;
