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
  LinearProgress,
  Avatar,
  List,
  ListItem,
  ListItemAvatar,
  ListItemText,
  Divider,
  Paper,
  Fab,
} from '@mui/material';
import {
  Search as SearchIcon,
  Refresh as RefreshIcon,
  Security as SecurityIcon,
  Warning as WarningIcon,
  Error as ErrorIcon,
  CheckCircle as CheckIcon,
  Language as DomainIcon,
  Block as BlockIcon,
  Info as InfoIcon,
  BugReport as ThreatIcon,
  Public as PublicIcon,
} from '@mui/icons-material';
import { apiService } from '../services/api';

const THREAT_LEVELS = {
  critical: { color: 'error', icon: ErrorIcon, label: 'Critical' },
  high: { color: 'warning', icon: WarningIcon, label: 'High' },
  medium: { color: 'info', icon: InfoIcon, label: 'Medium' },
  low: { color: 'success', icon: CheckIcon, label: 'Low' },
};

const THREAT_TYPES = {
  malware: { icon: ThreatIcon, label: 'Malware' },
  phishing: { icon: SecurityIcon, label: 'Phishing' },
  botnet: { icon: PublicIcon, label: 'Botnet' },
  suspicious: { icon: WarningIcon, label: 'Suspicious' },
  blocked: { icon: BlockIcon, label: 'Blocked' },
};

function ThreatIntel() {
  const theme = useTheme();
  const isMobile = useMediaQuery(theme.breakpoints.down('md'));
  
  const [threats, setThreats] = useState([]);
  const [filteredThreats, setFilteredThreats] = useState([]);
  const [page, setPage] = useState(0);
  const [rowsPerPage, setRowsPerPage] = useState(10);
  const [searchTerm, setSearchTerm] = useState('');
  const [severityFilter, setSeverityFilter] = useState('all');
  const [typeFilter, setTypeFilter] = useState('all');
  const [domainLookup, setDomainLookup] = useState('');
  const [lookupDialog, setLookupDialog] = useState(false);
  const [lookupResult, setLookupResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [lookupLoading, setLookupLoading] = useState(false);
  const [stats, setStats] = useState({
    total: 0,
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    blocked: 0,
  });

  // Fetch initial data
  useEffect(() => {
    fetchThreats();
  }, []);

  // Filter threats based on search, severity, and type
  useEffect(() => {
    let filtered = threats;
    
    if (searchTerm) {
      filtered = filtered.filter(threat =>
        threat.ip?.includes(searchTerm) ||
        threat.domain?.toLowerCase().includes(searchTerm.toLowerCase()) ||
        threat.description?.toLowerCase().includes(searchTerm.toLowerCase())
      );
    }
    
    if (severityFilter !== 'all') {
      filtered = filtered.filter(threat => threat.severity === severityFilter);
    }
    
    if (typeFilter !== 'all') {
      filtered = filtered.filter(threat => threat.type === typeFilter);
    }
    
    setFilteredThreats(filtered);
    setPage(0);
  }, [threats, searchTerm, severityFilter, typeFilter]);

  // Calculate stats when threats change
  useEffect(() => {
    const newStats = threats.reduce((acc, threat) => {
      acc.total++;
      acc[threat.severity] = (acc[threat.severity] || 0) + 1;
      if (threat.blocked) acc.blocked++;
      return acc;
    }, { total: 0, critical: 0, high: 0, medium: 0, low: 0, blocked: 0 });
    
    setStats(newStats);
  }, [threats]);

  const fetchThreats = async () => {
    try {
      setLoading(true);
      const threatData = await apiService.getThreats();
      setThreats(threatData);
    } catch (error) {
      console.error('Failed to fetch threats:', error);
      // Use mock data for development
      const mockData = apiService.generateMockData();
      setThreats(mockData.threats);
    } finally {
      setLoading(false);
    }
  };

  const handleDomainLookup = async () => {
    if (!domainLookup.trim()) return;
    
    try {
      setLookupLoading(true);
      const result = await apiService.analyzeDomain(domainLookup);
      setLookupResult(result);
    } catch (error) {
      console.error('Failed to analyze domain:', error);
      // Mock result for development
      setLookupResult({
        domain: domainLookup,
        ip: '192.168.1.' + Math.floor(Math.random() * 255),
        threat_level: ['low', 'medium', 'high', 'critical'][Math.floor(Math.random() * 4)],
        is_malicious: Math.random() > 0.7,
        reputation_score: Math.floor(Math.random() * 100),
        country: 'Unknown',
        last_seen: new Date().toISOString(),
        threat_types: ['suspicious', 'malware'].filter(() => Math.random() > 0.5),
      });
    } finally {
      setLookupLoading(false);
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

  const getThreatIcon = (type) => {
    const IconComponent = THREAT_TYPES[type]?.icon || ThreatIcon;
    return <IconComponent />;
  };

  const getThreatChip = (severity) => {
    const config = THREAT_LEVELS[severity] || THREAT_LEVELS.low;
    return (
      <Chip
        label={config.label}
        color={config.color}
        size="small"
        variant="outlined"
        sx={{ fontWeight: 500 }}
      />
    );
  };

  // Get unique values for filters
  const uniqueSeverities = [...new Set(threats.map(t => t.severity))].filter(Boolean);
  const uniqueTypes = [...new Set(threats.map(t => t.type))].filter(Boolean);

  return (
    <Box>
      {/* Header */}
      <Box display="flex" justifyContent="space-between" alignItems="center" mb={3}>
        <Box>
          <Typography variant={isMobile ? "h5" : "h4"} fontWeight="bold" gutterBottom>
            Threat Intelligence
          </Typography>
          <Typography variant="body1" color="textSecondary">
            Monitor and analyze security threats
          </Typography>
        </Box>
        <Button
          variant="contained"
          startIcon={<DomainIcon />}
          onClick={() => setLookupDialog(true)}
          size={isMobile ? "small" : "medium"}
        >
          Domain Lookup
        </Button>
      </Box>

      {/* Stats Cards */}
      <Grid container spacing={3} mb={3}>
        <Grid item xs={6} sm={6} md={2}>
          <Card elevation={2}>
            <CardContent sx={{ textAlign: 'center', py: 2 }}>
              <SecurityIcon sx={{ fontSize: 30, color: 'primary.main', mb: 1 }} />
              <Typography variant="h6" fontWeight="bold">
                {stats.total}
              </Typography>
              <Typography variant="body2" color="textSecondary">
                Total Threats
              </Typography>
            </CardContent>
          </Card>
        </Grid>
        
        <Grid item xs={6} sm={6} md={2}>
          <Card elevation={2}>
            <CardContent sx={{ textAlign: 'center', py: 2 }}>
              <ErrorIcon sx={{ fontSize: 30, color: 'error.main', mb: 1 }} />
              <Typography variant="h6" fontWeight="bold" color="error">
                {stats.critical}
              </Typography>
              <Typography variant="body2" color="textSecondary">
                Critical
              </Typography>
            </CardContent>
          </Card>
        </Grid>
        
        <Grid item xs={6} sm={6} md={2}>
          <Card elevation={2}>
            <CardContent sx={{ textAlign: 'center', py: 2 }}>
              <WarningIcon sx={{ fontSize: 30, color: 'warning.main', mb: 1 }} />
              <Typography variant="h6" fontWeight="bold" color="warning.main">
                {stats.high}
              </Typography>
              <Typography variant="body2" color="textSecondary">
                High
              </Typography>
            </CardContent>
          </Card>
        </Grid>
        
        <Grid item xs={6} sm={6} md={2}>
          <Card elevation={2}>
            <CardContent sx={{ textAlign: 'center', py: 2 }}>
              <InfoIcon sx={{ fontSize: 30, color: 'info.main', mb: 1 }} />
              <Typography variant="h6" fontWeight="bold" color="info.main">
                {stats.medium}
              </Typography>
              <Typography variant="body2" color="textSecondary">
                Medium
              </Typography>
            </CardContent>
          </Card>
        </Grid>
        
        <Grid item xs={6} sm={6} md={2}>
          <Card elevation={2}>
            <CardContent sx={{ textAlign: 'center', py: 2 }}>
              <CheckIcon sx={{ fontSize: 30, color: 'success.main', mb: 1 }} />
              <Typography variant="h6" fontWeight="bold" color="success.main">
                {stats.low}
              </Typography>
              <Typography variant="body2" color="textSecondary">
                Low
              </Typography>
            </CardContent>
          </Card>
        </Grid>
        
        <Grid item xs={6} sm={6} md={2}>
          <Card elevation={2}>
            <CardContent sx={{ textAlign: 'center', py: 2 }}>
              <BlockIcon sx={{ fontSize: 30, color: 'secondary.main', mb: 1 }} />
              <Typography variant="h6" fontWeight="bold" color="secondary.main">
                {stats.blocked}
              </Typography>
              <Typography variant="body2" color="textSecondary">
                Blocked
              </Typography>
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
                placeholder="Search threats..."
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
            
            <Grid item xs={12} sm={6} md={3}>
              <FormControl fullWidth size="small">
                <InputLabel>Severity</InputLabel>
                <Select
                  value={severityFilter}
                  label="Severity"
                  onChange={(e) => setSeverityFilter(e.target.value)}
                >
                  <MenuItem value="all">All Severities</MenuItem>
                  {uniqueSeverities.map(severity => (
                    <MenuItem key={severity} value={severity}>
                      {THREAT_LEVELS[severity]?.label || severity}
                    </MenuItem>
                  ))}
                </Select>
              </FormControl>
            </Grid>
            
            <Grid item xs={12} sm={6} md={3}>
              <FormControl fullWidth size="small">
                <InputLabel>Type</InputLabel>
                <Select
                  value={typeFilter}
                  label="Type"
                  onChange={(e) => setTypeFilter(e.target.value)}
                >
                  <MenuItem value="all">All Types</MenuItem>
                  {uniqueTypes.map(type => (
                    <MenuItem key={type} value={type}>
                      {THREAT_TYPES[type]?.label || type}
                    </MenuItem>
                  ))}
                </Select>
              </FormControl>
            </Grid>
            
            <Grid item xs={12} md={2}>
              <IconButton 
                onClick={fetchThreats} 
                color="primary" 
                disabled={loading}
              >
                <RefreshIcon />
              </IconButton>
            </Grid>
          </Grid>
        </CardContent>
      </Card>

      {loading && <LinearProgress sx={{ mb: 2 }} />}

      {/* Mobile List View */}
      {isMobile ? (
        <List>
          {filteredThreats
            .slice(page * rowsPerPage, page * rowsPerPage + rowsPerPage)
            .map((threat, index) => (
              <React.Fragment key={threat.id || index}>
                <ListItem alignItems="flex-start">
                  <ListItemAvatar>
                    <Avatar sx={{ bgcolor: THREAT_LEVELS[threat.severity]?.color + '.main' }}>
                      {getThreatIcon(threat.type)}
                    </Avatar>
                  </ListItemAvatar>
                  <ListItemText
                    primary={
                      <Box display="flex" alignItems="center" gap={1} flexWrap="wrap">
                        <Typography variant="subtitle2" fontFamily="monospace">
                          {threat.ip || threat.domain}
                        </Typography>
                        {getThreatChip(threat.severity)}
                        {threat.blocked && (
                          <Chip label="Blocked" size="small" color="secondary" />
                        )}
                      </Box>
                    }
                    secondary={
                      <Box>
                        <Typography variant="body2" color="textSecondary">
                          {threat.description}
                        </Typography>
                        <Typography variant="caption" color="textSecondary">
                          {formatTimestamp(threat.timestamp)}
                        </Typography>
                      </Box>
                    }
                  />
                </ListItem>
                {index < filteredThreats.length - 1 && <Divider variant="inset" component="li" />}
              </React.Fragment>
            ))}
        </List>
      ) : (
        /* Desktop Table View */
        <Card elevation={2}>
          <CardContent sx={{ p: 0 }}>
            <TableContainer>
              <Table>
                <TableHead>
                  <TableRow sx={{ bgcolor: 'background.default' }}>
                    <TableCell><strong>Timestamp</strong></TableCell>
                    <TableCell><strong>IP/Domain</strong></TableCell>
                    <TableCell><strong>Type</strong></TableCell>
                    <TableCell><strong>Severity</strong></TableCell>
                    <TableCell><strong>Description</strong></TableCell>
                    <TableCell><strong>Status</strong></TableCell>
                  </TableRow>
                </TableHead>
                <TableBody>
                  {filteredThreats
                    .slice(page * rowsPerPage, page * rowsPerPage + rowsPerPage)
                    .map((threat, index) => (
                      <TableRow 
                        key={threat.id || index}
                        hover
                        sx={{ '&:nth-of-type(odd)': { bgcolor: 'action.hover' } }}
                      >
                        <TableCell>
                          <Typography variant="body2" color="textSecondary">
                            {formatTimestamp(threat.timestamp)}
                          </Typography>
                        </TableCell>
                        <TableCell>
                          <Typography variant="body2" fontFamily="monospace">
                            {threat.ip || threat.domain}
                          </Typography>
                        </TableCell>
                        <TableCell>
                          <Box display="flex" alignItems="center" gap={1}>
                            {getThreatIcon(threat.type)}
                            <Typography variant="body2">
                              {THREAT_TYPES[threat.type]?.label || threat.type}
                            </Typography>
                          </Box>
                        </TableCell>
                        <TableCell>
                          {getThreatChip(threat.severity)}
                        </TableCell>
                        <TableCell>
                          <Typography variant="body2">
                            {threat.description}
                          </Typography>
                        </TableCell>
                        <TableCell>
                          {threat.blocked ? (
                            <Chip label="Blocked" size="small" color="secondary" />
                          ) : (
                            <Chip label="Active" size="small" color="warning" />
                          )}
                        </TableCell>
                      </TableRow>
                    ))}
                </TableBody>
              </Table>
            </TableContainer>
            
            <TablePagination
              rowsPerPageOptions={[5, 10, 25, 50]}
              component="div"
              count={filteredThreats.length}
              rowsPerPage={rowsPerPage}
              page={page}
              onPageChange={handleChangePage}
              onRowsPerPageChange={handleChangeRowsPerPage}
            />
          </CardContent>
        </Card>
      )}

      {/* Domain Lookup Dialog */}
      <Dialog 
        open={lookupDialog} 
        onClose={() => setLookupDialog(false)}
        maxWidth="md"
        fullWidth
        fullScreen={isMobile}
      >
        <DialogTitle>
          <Box display="flex" alignItems="center" gap={1}>
            <DomainIcon />
            Domain/IP Threat Analysis
          </Box>
        </DialogTitle>
        <DialogContent>
          <Box mt={2}>
            <TextField
              fullWidth
              label="Domain or IP Address"
              value={domainLookup}
              onChange={(e) => setDomainLookup(e.target.value)}
              placeholder="example.com or 192.168.1.1"
              onKeyPress={(e) => e.key === 'Enter' && handleDomainLookup()}
            />
            
            {lookupLoading && (
              <Box mt={2}>
                <LinearProgress />
                <Typography variant="body2" color="textSecondary" align="center" mt={1}>
                  Analyzing threat intelligence...
                </Typography>
              </Box>
            )}
            
            {lookupResult && (
              <Paper elevation={1} sx={{ mt: 3, p: 2 }}>
                <Typography variant="h6" gutterBottom>
                  Analysis Results
                </Typography>
                
                <Grid container spacing={2}>
                  <Grid item xs={12} sm={6}>
                    <Typography variant="subtitle2" color="textSecondary">
                      Domain/IP
                    </Typography>
                    <Typography variant="body1" fontFamily="monospace">
                      {lookupResult.domain}
                    </Typography>
                  </Grid>
                  
                  <Grid item xs={12} sm={6}>
                    <Typography variant="subtitle2" color="textSecondary">
                      Threat Level
                    </Typography>
                    <Box mt={0.5}>
                      {getThreatChip(lookupResult.threat_level)}
                    </Box>
                  </Grid>
                  
                  <Grid item xs={12} sm={6}>
                    <Typography variant="subtitle2" color="textSecondary">
                      Reputation Score
                    </Typography>
                    <Box display="flex" alignItems="center" gap={1}>
                      <Typography variant="h6" 
                        color={lookupResult.reputation_score > 70 ? 'success.main' : 
                               lookupResult.reputation_score > 40 ? 'warning.main' : 'error.main'}
                      >
                        {lookupResult.reputation_score}/100
                      </Typography>
                    </Box>
                  </Grid>
                  
                  <Grid item xs={12} sm={6}>
                    <Typography variant="subtitle2" color="textSecondary">
                      Status
                    </Typography>
                    <Chip 
                      label={lookupResult.is_malicious ? 'Malicious' : 'Clean'}
                      color={lookupResult.is_malicious ? 'error' : 'success'}
                      icon={lookupResult.is_malicious ? <ErrorIcon /> : <CheckIcon />}
                    />
                  </Grid>
                  
                  {lookupResult.country && (
                    <Grid item xs={12}>
                      <Typography variant="subtitle2" color="textSecondary">
                        Country
                      </Typography>
                      <Typography variant="body1">
                        {lookupResult.country}
                      </Typography>
                    </Grid>
                  )}
                  
                  {lookupResult.threat_types?.length > 0 && (
                    <Grid item xs={12}>
                      <Typography variant="subtitle2" color="textSecondary" gutterBottom>
                        Threat Types
                      </Typography>
                      <Box display="flex" gap={1} flexWrap="wrap">
                        {lookupResult.threat_types.map(type => (
                          <Chip 
                            key={type}
                            label={THREAT_TYPES[type]?.label || type}
                            size="small"
                            variant="outlined"
                          />
                        ))}
                      </Box>
                    </Grid>
                  )}
                </Grid>
              </Paper>
            )}
          </Box>
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setLookupDialog(false)}>Close</Button>
          <Button 
            variant="contained" 
            onClick={handleDomainLookup}
            disabled={!domainLookup.trim() || lookupLoading}
            startIcon={<SearchIcon />}
          >
            Analyze
          </Button>
        </DialogActions>
      </Dialog>

      {/* Floating Action Button for mobile */}
      {isMobile && (
        <Fab
          color="primary"
          sx={{ position: 'fixed', bottom: 16, right: 16 }}
          onClick={() => setLookupDialog(true)}
        >
          <SearchIcon />
        </Fab>
      )}
    </Box>
  );
}

export default ThreatIntel;
