import React, { useState } from 'react';
import {
  Box,
  Grid,
  Card,
  CardContent,
  Typography,
  TextField,
  Button,
  Alert,
  CircularProgress,
  Chip,
  List,
  ListItem,
  ListItemText,
  Paper,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  LinearProgress,
  Tab,
  Tabs,
  Divider
} from '@mui/material';
import {
  Security as SecurityIcon,
  Warning as WarningIcon,
  CheckCircle as SafeIcon,
  Error as MaliciousIcon,
  Search as SearchIcon,
  Public as DomainIcon,
  Router as IpIcon,
  InsertDriveFile as FileIcon,
  Link as UrlIcon
} from '@mui/icons-material';
import { apiService } from '../services/api';

function ThreatAnalyzer() {
  const [activeTab, setActiveTab] = useState(0);
  const [loading, setLoading] = useState(false);
  const [searchQuery, setSearchQuery] = useState('');
  const [results, setResults] = useState(null);
  const [error, setError] = useState('');
  const [searchHistory, setSearchHistory] = useState([]);

  const searchTypes = [
    { label: 'Domain Analysis', icon: <DomainIcon />, placeholder: 'Enter domain (e.g., example.com)' },
    { label: 'IP Analysis', icon: <IpIcon />, placeholder: 'Enter IP address (e.g., 1.2.3.4)' },
    { label: 'File Hash', icon: <FileIcon />, placeholder: 'Enter file hash (MD5, SHA1, SHA256)' },
    { label: 'URL Scan', icon: <UrlIcon />, placeholder: 'Enter URL (e.g., https://example.com/path)' }
  ];

  const handleSearch = async () => {
    if (!searchQuery.trim()) {
      setError('Please enter a search query');
      return;
    }

    setLoading(true);
    setError('');
    setResults(null);

    try {
      let result;
      const query = searchQuery.trim();

      switch (activeTab) {
        case 0: // Domain
          result = await apiService.analyzeDomain(query);
          break;
        case 1: // IP
          result = await apiService.analyzeIP(query);
          break;
        case 2: // File Hash
          result = await apiService.analyzeFileHash(query);
          break;
        case 3: // URL
          result = await apiService.analyzeURL(query);
          break;
        default:
          throw new Error('Invalid search type');
      }

      setResults(result);
      
      // Add to search history
      const historyItem = {
        query,
        type: searchTypes[activeTab].label,
        timestamp: new Date().toLocaleString(),
        result: result.virustotal || result
      };
      setSearchHistory(prev => [historyItem, ...prev.slice(0, 9)]); // Keep last 10

    } catch (err) {
      setError(err.message || 'Analysis failed');
    } finally {
      setLoading(false);
    }
  };

  const handleKeyPress = (event) => {
    if (event.key === 'Enter') {
      handleSearch();
    }
  };

  const getThreatLevel = (maliciousCount, totalEngines) => {
    if (totalEngines === 0) return { level: 'unknown', color: 'default', text: 'Unknown' };
    
    const ratio = maliciousCount / totalEngines;
    if (ratio === 0) return { level: 'safe', color: 'success', text: 'Safe' };
    if (ratio < 0.1) return { level: 'low', color: 'warning', text: 'Low Risk' };
    if (ratio < 0.3) return { level: 'medium', color: 'error', text: 'Medium Risk' };
    return { level: 'high', color: 'error', text: 'High Risk' };
  };

  const renderVirusTotalResults = (vt) => {
    if (!vt || !vt.scanned) {
      return (
        <Alert severity="info">
          No VirusTotal data available for this query.
        </Alert>
      );
    }

    const threat = getThreatLevel(vt.malicious_count, vt.total_engines);
    const detectionRatio = vt.total_engines > 0 ? (vt.malicious_count / vt.total_engines * 100).toFixed(1) : 0;

    return (
      <Grid container spacing={3}>
        {/* Summary Cards */}
        <Grid item xs={12} md={3}>
          <Card>
            <CardContent>
              <Box display="flex" alignItems="center" mb={1}>
                {threat.level === 'safe' ? <SafeIcon color="success" /> : 
                 threat.level === 'low' ? <WarningIcon color="warning" /> :
                 <MaliciousIcon color="error" />}
                <Typography variant="h6" ml={1}>
                  Threat Level
                </Typography>
              </Box>
              <Chip 
                label={threat.text}
                color={threat.color}
                size="small"
              />
            </CardContent>
          </Card>
        </Grid>

        <Grid item xs={12} md={3}>
          <Card>
            <CardContent>
              <Typography variant="h6">Detection Ratio</Typography>
              <Typography variant="h4" color={threat.color}>
                {vt.malicious_count}/{vt.total_engines}
              </Typography>
              <Typography variant="body2" color="textSecondary">
                {detectionRatio}% detected
              </Typography>
            </CardContent>
          </Card>
        </Grid>

        <Grid item xs={12} md={3}>
          <Card>
            <CardContent>
              <Typography variant="h6">Malicious</Typography>
              <Typography variant="h4" color="error">
                {vt.malicious_count}
              </Typography>
            </CardContent>
          </Card>
        </Grid>

        <Grid item xs={12} md={3}>
          <Card>
            <CardContent>
              <Typography variant="h6">Clean</Typography>
              <Typography variant="h4" color="success">
                {vt.clean_count}
              </Typography>
            </CardContent>
          </Card>
        </Grid>

        {/* Detection Progress */}
        <Grid item xs={12}>
          <Card>
            <CardContent>
              <Typography variant="h6" gutterBottom>
                Detection Progress
              </Typography>
              <Box mb={2}>
                <LinearProgress 
                  variant="determinate" 
                  value={detectionRatio} 
                  color={threat.color}
                  sx={{ height: 10, borderRadius: 5 }}
                />
              </Box>
              <Typography variant="body2">
                {vt.malicious_count} out of {vt.total_engines} security vendors flagged this as malicious
              </Typography>
            </CardContent>
          </Card>
        </Grid>

        {/* Engine Results */}
        {vt.engines && Object.keys(vt.engines).length > 0 && (
          <Grid item xs={12}>
            <Card>
              <CardContent>
                <Typography variant="h6" gutterBottom>
                  Security Vendor Results
                </Typography>
                <TableContainer component={Paper} variant="outlined">
                  <Table size="small">
                    <TableHead>
                      <TableRow>
                        <TableCell>Engine</TableCell>
                        <TableCell>Category</TableCell>
                        <TableCell>Result</TableCell>
                      </TableRow>
                    </TableHead>
                    <TableBody>
                      {Object.entries(vt.engines).map(([engine, result]) => (
                        <TableRow key={engine}>
                          <TableCell>{engine}</TableCell>
                          <TableCell>
                            <Chip 
                              label={result.category}
                              size="small"
                              color={
                                result.category === 'malicious' ? 'error' :
                                result.category === 'suspicious' ? 'warning' :
                                'success'
                              }
                            />
                          </TableCell>
                          <TableCell>{result.result || 'Clean'}</TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </TableContainer>
              </CardContent>
            </Card>
          </Grid>
        )}

        {/* Additional Information */}
        {(vt.categories || vt.reputation !== undefined) && (
          <Grid item xs={12}>
            <Card>
              <CardContent>
                <Typography variant="h6" gutterBottom>
                  Additional Information
                </Typography>
                {vt.categories && Object.keys(vt.categories).length > 0 && (
                  <Box mb={2}>
                    <Typography variant="subtitle1">Categories:</Typography>
                    <Box display="flex" gap={1} flexWrap="wrap">
                      {Object.entries(vt.categories).map(([category, count]) => (
                        <Chip key={category} label={`${category} (${count})`} size="small" />
                      ))}
                    </Box>
                  </Box>
                )}
                {vt.reputation !== undefined && (
                  <Typography variant="body2">
                    Reputation Score: {vt.reputation}
                  </Typography>
                )}
              </CardContent>
            </Card>
          </Grid>
        )}
      </Grid>
    );
  };

  const renderSearchHistory = () => (
    <Card>
      <CardContent>
        <Typography variant="h6" gutterBottom>
          Recent Searches
        </Typography>
        {searchHistory.length === 0 ? (
          <Typography variant="body2" color="textSecondary">
            No recent searches
          </Typography>
        ) : (
          <List>
            {searchHistory.map((item, index) => (
              <ListItem 
                key={index}
                button
                onClick={() => {
                  setSearchQuery(item.query);
                  const typeIndex = searchTypes.findIndex(t => t.label === item.type);
                  if (typeIndex !== -1) setActiveTab(typeIndex);
                }}
              >
                <ListItemText
                  primary={item.query}
                  secondary={`${item.type} - ${item.timestamp}`}
                />
                <Chip 
                  label={getThreatLevel(
                    item.result.malicious_count || 0, 
                    item.result.total_engines || 0
                  ).text}
                  size="small"
                  color={getThreatLevel(
                    item.result.malicious_count || 0, 
                    item.result.total_engines || 0
                  ).color}
                />
              </ListItem>
            ))}
          </List>
        )}
      </CardContent>
    </Card>
  );

  return (
    <Box>
      <Typography variant="h4" gutterBottom>
        <SecurityIcon sx={{ mr: 1, verticalAlign: 'middle' }} />
        Threat Analyzer
      </Typography>
      <Typography variant="body1" color="textSecondary" gutterBottom>
        Comprehensive threat analysis powered by VirusTotal
      </Typography>

      <Grid container spacing={3}>
        {/* Search Interface */}
        <Grid item xs={12} lg={8}>
          <Card>
            <CardContent>
              <Box sx={{ borderBottom: 1, borderColor: 'divider', mb: 3 }}>
                <Tabs value={activeTab} onChange={(e, newValue) => setActiveTab(newValue)}>
                  {searchTypes.map((type, index) => (
                    <Tab
                      key={index}
                      icon={type.icon}
                      label={type.label}
                      iconPosition="start"
                    />
                  ))}
                </Tabs>
              </Box>

              <Box display="flex" gap={2} mb={2}>
                <TextField
                  fullWidth
                  placeholder={searchTypes[activeTab].placeholder}
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  onKeyPress={handleKeyPress}
                  disabled={loading}
                />
                <Button
                  variant="contained"
                  startIcon={loading ? <CircularProgress size={20} /> : <SearchIcon />}
                  onClick={handleSearch}
                  disabled={loading}
                >
                  Analyze
                </Button>
              </Box>

              {error && (
                <Alert severity="error" sx={{ mb: 2 }}>
                  {error}
                </Alert>
              )}

              {results && (
                <Box>
                  <Divider sx={{ my: 3 }} />
                  <Typography variant="h5" gutterBottom>
                    Analysis Results
                  </Typography>
                  {renderVirusTotalResults(results.virustotal || results)}
                </Box>
              )}
            </CardContent>
          </Card>
        </Grid>

        {/* Sidebar */}
        <Grid item xs={12} lg={4}>
          {renderSearchHistory()}
        </Grid>
      </Grid>
    </Box>
  );
}

export default ThreatAnalyzer;