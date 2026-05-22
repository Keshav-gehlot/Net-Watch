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
  ListItemIcon,
  Paper,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  Accordion,
  AccordionSummary,
  AccordionDetails,
  Divider
} from '@mui/material';
import {
  Web as DomainIcon,
  Search as SearchIcon,
  Public as SubdomainIcon,
  Email as MxIcon,
  Description as TxtIcon,
  Computer as HostIcon,
  ExpandMore as ExpandMoreIcon,
  Info as InfoIcon,
  Security as SecurityIcon,
  Warning as WarningIcon,
  CheckCircle as SafeIcon,
  Storage as DatabaseIcon,
  NetworkCheck as NetworkIcon,
  Settings as DnsIcon,
  Dns as NsIcon,
  Language as ARecordIcon,
  LocationOn as LocationIcon,
  Business as AsnIcon,
  Cloud as HostingIcon,
  Build as ServiceIcon,
  Router as RouterIcon,
  Visibility as OpenPortIcon
} from '@mui/icons-material';
import { apiService } from '../services/api';

function DomainIntelligence() {
  const [loading, setLoading] = useState(false);
  const [domain, setDomain] = useState('');
  const [results, setResults] = useState(null);
  const [error, setError] = useState('');
  const [searchHistory, setSearchHistory] = useState([]);

  const handleSearch = async () => {
    if (!domain.trim()) {
      setError('Please enter a domain name');
      return;
    }

    setLoading(true);
    setError('');
    setResults(null);

    try {
      const result = await apiService.analyzeDomain(domain.trim());
      setResults(result);
      
      // Add to search history
      const historyItem = {
        domain: domain.trim(),
        timestamp: new Date().toLocaleString(),
        subdomainCount: result.details?.dnsdumpster?.subdomains?.length || 0,
        hostCount: result.details?.dnsdumpster?.host_records?.length || 0
      };
      setSearchHistory(prev => [historyItem, ...prev.slice(0, 9)]); // Keep last 10

    } catch (err) {
      setError(err.message || 'Domain analysis failed');
    } finally {
      setLoading(false);
    }
  };

  const handleKeyPress = (event) => {
    if (event.key === 'Enter') {
      handleSearch();
    }
  };

  const renderDNSRecords = (dnsData) => {
    if (!dnsData || !dnsData.scanned) {
      return (
        <Alert severity="info">
          No DNS reconnaissance data available for this domain.
        </Alert>
      );
    }

    const hasSubdomains = dnsData.subdomains && dnsData.subdomains.length > 0;
    const hasHosts = dnsData.host_records && dnsData.host_records.length > 0;
    const hasMX = dnsData.mx_records && dnsData.mx_records.length > 0;
    const hasTXT = dnsData.txt_records && dnsData.txt_records.length > 0;
    const hasNS = dnsData.ns_records && dnsData.ns_records.length > 0;
    const hasARecords = dnsData.a_records && dnsData.a_records.length > 0;
    const hasHostingInfo = dnsData.hosting_info && dnsData.hosting_info.length > 0;
    const hasServices = dnsData.services && dnsData.services.length > 0;

    return (
      <Grid container spacing={3}>
        {/* Summary Cards */}
        <Grid item xs={12} md={2}>
          <Card>
            <CardContent>
              <Box display="flex" alignItems="center" mb={1}>
                <SubdomainIcon color="primary" />
                <Typography variant="h6" ml={1}>
                  Subdomains
                </Typography>
              </Box>
              <Typography variant="h4">
                {dnsData.subdomains?.length || 0}
              </Typography>
            </CardContent>
          </Card>
        </Grid>

        <Grid item xs={12} md={2}>
          <Card>
            <CardContent>
              <Box display="flex" alignItems="center" mb={1}>
                <ARecordIcon color="info" />
                <Typography variant="h6" ml={1}>
                  A Records
                </Typography>
              </Box>
              <Typography variant="h4">
                {dnsData.a_records?.length || 0}
              </Typography>
            </CardContent>
          </Card>
        </Grid>

        <Grid item xs={12} md={2}>
          <Card>
            <CardContent>
              <Box display="flex" alignItems="center" mb={1}>
                <NsIcon color="secondary" />
                <Typography variant="h6" ml={1}>
                  NS Records
                </Typography>
              </Box>
              <Typography variant="h4">
                {dnsData.ns_records?.length || 0}
              </Typography>
            </CardContent>
          </Card>
        </Grid>

        <Grid item xs={12} md={2}>
          <Card>
            <CardContent>
              <Box display="flex" alignItems="center" mb={1}>
                <MxIcon color="success" />
                <Typography variant="h6" ml={1}>
                  MX Records
                </Typography>
              </Box>
              <Typography variant="h4">
                {dnsData.mx_records?.length || 0}
              </Typography>
            </CardContent>
          </Card>
        </Grid>

        <Grid item xs={12} md={2}>
          <Card>
            <CardContent>
              <Box display="flex" alignItems="center" mb={1}>
                <TxtIcon color="warning" />
                <Typography variant="h6" ml={1}>
                  TXT Records
                </Typography>
              </Box>
              <Typography variant="h4">
                {dnsData.txt_records?.length || 0}
              </Typography>
            </CardContent>
          </Card>
        </Grid>

        <Grid item xs={12} md={2}>
          <Card>
            <CardContent>
              <Box display="flex" alignItems="center" mb={1}>
                <HostIcon color="error" />
                <Typography variant="h6" ml={1}>
                  Host Records
                </Typography>
              </Box>
              <Typography variant="h4">
                {dnsData.host_records?.length || 0}
              </Typography>
            </CardContent>
          </Card>
        </Grid>

        {/* Fallback Warning */}
        {dnsData.fallback_used && (
          <Grid item xs={12}>
            <Alert severity="warning" icon={<WarningIcon />}>
              DNSDumpster API was unavailable. Results generated using basic DNS resolution.
            </Alert>
          </Grid>
        )}

        {/* Subdomains */}
        {hasSubdomains && (
          <Grid item xs={12}>
            <Accordion defaultExpanded>
              <AccordionSummary expandIcon={<ExpandMoreIcon />}>
                <Typography variant="h6">
                  <SubdomainIcon sx={{ mr: 1, verticalAlign: 'middle' }} />
                  Discovered Subdomains ({dnsData.subdomains.length})
                </Typography>
              </AccordionSummary>
              <AccordionDetails>
                <TableContainer component={Paper} variant="outlined">
                  <Table size="small">
                    <TableHead>
                      <TableRow>
                        <TableCell>Subdomain</TableCell>
                        <TableCell>Status</TableCell>
                      </TableRow>
                    </TableHead>
                    <TableBody>
                      {dnsData.subdomains.map((subdomain, index) => (
                        <TableRow key={index}>
                          <TableCell>
                            <Typography variant="body2" fontFamily="monospace">
                              {subdomain}
                            </Typography>
                          </TableCell>
                          <TableCell>
                            <Chip 
                              label="Active" 
                              size="small" 
                              color="success" 
                            />
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </TableContainer>
              </AccordionDetails>
            </Accordion>
          </Grid>
        )}

        {/* Host Records */}
        {hasHosts && (
          <Grid item xs={12}>
            <Accordion>
              <AccordionSummary expandIcon={<ExpandMoreIcon />}>
                <Typography variant="h6">
                  <HostIcon sx={{ mr: 1, verticalAlign: 'middle' }} />
                  Host Records ({dnsData.host_records.length})
                </Typography>
              </AccordionSummary>
              <AccordionDetails>
                <TableContainer component={Paper} variant="outlined">
                  <Table size="small">
                    <TableHead>
                      <TableRow>
                        <TableCell>Host</TableCell>
                        <TableCell>IP</TableCell>
                        <TableCell>ASN</TableCell>
                        <TableCell>ASN Name</TableCell>
                        <TableCell>Open Services</TableCell>
                        <TableCell>Reverse IP</TableCell>
                        <TableCell>Location</TableCell>
                      </TableRow>
                    </TableHead>
                    <TableBody>
                      {dnsData.host_records.map((record, index) => (
                        <TableRow key={index}>
                          <TableCell>
                            <Typography variant="body2" fontFamily="monospace">
                              {record.host}
                            </Typography>
                          </TableCell>
                          <TableCell>
                            <Box display="flex" gap={1} flexWrap="wrap">
                              {record.ips?.map((ip, ipIndex) => (
                                <Chip 
                                  key={ipIndex}
                                  label={ip} 
                                  size="small" 
                                  variant="outlined"
                                />
                              )) || (
                                <Chip 
                                  label={record.ip || 'N/A'} 
                                  size="small" 
                                  variant="outlined"
                                />
                              )}
                            </Box>
                          </TableCell>
                          <TableCell>
                            <Typography variant="body2" fontFamily="monospace">
                              {record.asn || 'N/A'}
                            </Typography>
                          </TableCell>
                          <TableCell>
                            <Typography variant="body2">
                              {record.asn_name || 'Unknown'}
                            </Typography>
                          </TableCell>
                          <TableCell>
                            <Box display="flex" gap={1} flexWrap="wrap">
                              {record.open_services?.map((service, serviceIndex) => (
                                <Chip 
                                  key={serviceIndex}
                                  label={service} 
                                  size="small" 
                                  color="primary"
                                  icon={<OpenPortIcon />}
                                />
                              )) || (
                                <Typography variant="body2" color="textSecondary">
                                  None detected
                                </Typography>
                              )}
                            </Box>
                          </TableCell>
                          <TableCell>
                            <Typography variant="body2" fontFamily="monospace">
                              {record.reverse_ip || 'N/A'}
                            </Typography>
                          </TableCell>
                          <TableCell>
                            <Box display="flex" alignItems="center" gap={1}>
                              <LocationIcon fontSize="small" />
                              <Typography variant="body2">
                                {record.location || 'Unknown'}
                              </Typography>
                            </Box>
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </TableContainer>
              </AccordionDetails>
            </Accordion>
          </Grid>
        )}

        {/* A Records (Subdomains from Dataset) */}
        {hasARecords && (
          <Grid item xs={12}>
            <Accordion>
              <AccordionSummary expandIcon={<ExpandMoreIcon />}>
                <Typography variant="h6">
                  <ARecordIcon sx={{ mr: 1, verticalAlign: 'middle' }} />
                  A Records - Subdomains from Dataset ({dnsData.a_records.length})
                </Typography>
              </AccordionSummary>
              <AccordionDetails>
                <TableContainer component={Paper} variant="outlined">
                  <Table size="small">
                    <TableHead>
                      <TableRow>
                        <TableCell>Subdomain</TableCell>
                        <TableCell>IP Address</TableCell>
                        <TableCell>ASN</TableCell>
                        <TableCell>ASN Name</TableCell>
                        <TableCell>Country</TableCell>
                        <TableCell>Status</TableCell>
                      </TableRow>
                    </TableHead>
                    <TableBody>
                      {dnsData.a_records.map((record, index) => (
                        <TableRow key={index}>
                          <TableCell>
                            <Typography variant="body2" fontFamily="monospace">
                              {record.subdomain}
                            </Typography>
                          </TableCell>
                          <TableCell>
                            <Chip 
                              label={record.ip} 
                              size="small" 
                              variant="outlined"
                            />
                          </TableCell>
                          <TableCell>
                            <Box display="flex" alignItems="center" gap={1}>
                              <AsnIcon fontSize="small" />
                              <Typography variant="body2" fontFamily="monospace">
                                {record.asn || 'N/A'}
                              </Typography>
                            </Box>
                          </TableCell>
                          <TableCell>
                            <Typography variant="body2">
                              {record.asn_name || 'Unknown'}
                            </Typography>
                          </TableCell>
                          <TableCell>
                            <Typography variant="body2">
                              {record.country || 'Unknown'}
                            </Typography>
                          </TableCell>
                          <TableCell>
                            <Chip 
                              label={record.status || 'Active'} 
                              size="small" 
                              color={record.status === 'Active' ? 'success' : 'default'}
                            />
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </TableContainer>
              </AccordionDetails>
            </Accordion>
          </Grid>
        )}

        {/* NS Records */}
        {hasNS && (
          <Grid item xs={12}>
            <Accordion>
              <AccordionSummary expandIcon={<ExpandMoreIcon />}>
                <Typography variant="h6">
                  <NsIcon sx={{ mr: 1, verticalAlign: 'middle' }} />
                  Name Server Records ({dnsData.ns_records.length})
                </Typography>
              </AccordionSummary>
              <AccordionDetails>
                <TableContainer component={Paper} variant="outlined">
                  <Table size="small">
                    <TableHead>
                      <TableRow>
                        <TableCell>Name Server</TableCell>
                        <TableCell>IP Address</TableCell>
                        <TableCell>Location</TableCell>
                        <TableCell>Provider</TableCell>
                      </TableRow>
                    </TableHead>
                    <TableBody>
                      {dnsData.ns_records.map((ns, index) => (
                        <TableRow key={index}>
                          <TableCell>
                            <Typography variant="body2" fontFamily="monospace">
                              {ns.nameserver || ns}
                            </Typography>
                          </TableCell>
                          <TableCell>
                            <Chip 
                              label={ns.ip || 'Resolving...'} 
                              size="small" 
                              variant="outlined"
                            />
                          </TableCell>
                          <TableCell>
                            <Box display="flex" alignItems="center" gap={1}>
                              <LocationIcon fontSize="small" />
                              <Typography variant="body2">
                                {ns.location || 'Unknown'}
                              </Typography>
                            </Box>
                          </TableCell>
                          <TableCell>
                            <Typography variant="body2">
                              {ns.provider || 'Unknown'}
                            </Typography>
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </TableContainer>
              </AccordionDetails>
            </Accordion>
          </Grid>
        )}

        {/* MX Records */}
        {hasMX && (
          <Grid item xs={12}>
            <Accordion>
              <AccordionSummary expandIcon={<ExpandMoreIcon />}>
                <Typography variant="h6">
                  <MxIcon sx={{ mr: 1, verticalAlign: 'middle' }} />
                  Mail Exchange Records ({dnsData.mx_records.length})
                </Typography>
              </AccordionSummary>
              <AccordionDetails>
                <List>
                  {dnsData.mx_records.map((mx, index) => (
                    <ListItem key={index}>
                      <ListItemIcon>
                        <MxIcon color="success" />
                      </ListItemIcon>
                      <ListItemText 
                        primary={mx}
                        secondary="Mail server"
                      />
                    </ListItem>
                  ))}
                </List>
              </AccordionDetails>
            </Accordion>
          </Grid>
        )}

        {/* TXT Records */}
        {hasTXT && (
          <Grid item xs={12}>
            <Accordion>
              <AccordionSummary expandIcon={<ExpandMoreIcon />}>
                <Typography variant="h6">
                  <TxtIcon sx={{ mr: 1, verticalAlign: 'middle' }} />
                  TXT Records ({dnsData.txt_records.length})
                </Typography>
              </AccordionSummary>
              <AccordionDetails>
                <List>
                  {dnsData.txt_records.map((txt, index) => (
                    <ListItem key={index}>
                      <ListItemIcon>
                        <TxtIcon color="warning" />
                      </ListItemIcon>
                      <ListItemText 
                        primary={txt.record || txt}
                        secondary={
                          <Box>
                            <Typography variant="caption" display="block">
                              {txt.type || 'Text record'}
                            </Typography>
                            {txt.description && (
                              <Typography variant="body2" color="textSecondary">
                                {txt.description}
                              </Typography>
                            )}
                          </Box>
                        }
                        sx={{ wordBreak: 'break-all' }}
                      />
                    </ListItem>
                  ))}
                </List>
              </AccordionDetails>
            </Accordion>
          </Grid>
        )}

        {/* System Locations */}
        <Grid item xs={12}>
          <Accordion>
            <AccordionSummary expandIcon={<ExpandMoreIcon />}>
              <Typography variant="h6">
                <LocationIcon sx={{ mr: 1, verticalAlign: 'middle' }} />
                System Locations
              </Typography>
            </AccordionSummary>
            <AccordionDetails>
              <TableContainer component={Paper} variant="outlined">
                <Table size="small">
                  <TableHead>
                    <TableRow>
                      <TableCell>IP Address</TableCell>
                      <TableCell>Country</TableCell>
                      <TableCell>Region</TableCell>
                      <TableCell>City</TableCell>
                      <TableCell>ISP</TableCell>
                      <TableCell>Organization</TableCell>
                    </TableRow>
                  </TableHead>
                  <TableBody>
                    {dnsData.locations?.map((location, index) => (
                      <TableRow key={index}>
                        <TableCell>
                          <Chip 
                            label={location.ip} 
                            size="small" 
                            variant="outlined"
                          />
                        </TableCell>
                        <TableCell>
                          <Typography variant="body2">
                            {location.country || 'Unknown'}
                          </Typography>
                        </TableCell>
                        <TableCell>
                          <Typography variant="body2">
                            {location.region || 'Unknown'}
                          </Typography>
                        </TableCell>
                        <TableCell>
                          <Typography variant="body2">
                            {location.city || 'Unknown'}
                          </Typography>
                        </TableCell>
                        <TableCell>
                          <Typography variant="body2">
                            {location.isp || 'Unknown'}
                          </Typography>
                        </TableCell>
                        <TableCell>
                          <Typography variant="body2">
                            {location.organization || 'Unknown'}
                          </Typography>
                        </TableCell>
                      </TableRow>
                    )) || (
                      <TableRow>
                        <TableCell colSpan={6}>
                          <Typography variant="body2" color="textSecondary" align="center">
                            Location data will be populated when available
                          </Typography>
                        </TableCell>
                      </TableRow>
                    )}
                  </TableBody>
                </Table>
              </TableContainer>
            </AccordionDetails>
          </Accordion>
        </Grid>

        {/* Hosting / Networks */}
        {hasHostingInfo && (
          <Grid item xs={12}>
            <Accordion>
              <AccordionSummary expandIcon={<ExpandMoreIcon />}>
                <Typography variant="h6">
                  <HostingIcon sx={{ mr: 1, verticalAlign: 'middle' }} />
                  Hosting / Networks ({dnsData.hosting_info.length})
                </Typography>
              </AccordionSummary>
              <AccordionDetails>
                <TableContainer component={Paper} variant="outlined">
                  <Table size="small">
                    <TableHead>
                      <TableRow>
                        <TableCell>IP Range</TableCell>
                        <TableCell>ASN</TableCell>
                        <TableCell>Network Name</TableCell>
                        <TableCell>Hosting Provider</TableCell>
                        <TableCell>Data Center</TableCell>
                        <TableCell>Network Type</TableCell>
                      </TableRow>
                    </TableHead>
                    <TableBody>
                      {dnsData.hosting_info.map((hosting, index) => (
                        <TableRow key={index}>
                          <TableCell>
                            <Typography variant="body2" fontFamily="monospace">
                              {hosting.ip_range}
                            </Typography>
                          </TableCell>
                          <TableCell>
                            <Box display="flex" alignItems="center" gap={1}>
                              <AsnIcon fontSize="small" />
                              <Typography variant="body2" fontFamily="monospace">
                                {hosting.asn}
                              </Typography>
                            </Box>
                          </TableCell>
                          <TableCell>
                            <Typography variant="body2">
                              {hosting.network_name}
                            </Typography>
                          </TableCell>
                          <TableCell>
                            <Typography variant="body2">
                              {hosting.provider}
                            </Typography>
                          </TableCell>
                          <TableCell>
                            <Typography variant="body2">
                              {hosting.datacenter || 'Unknown'}
                            </Typography>
                          </TableCell>
                          <TableCell>
                            <Chip 
                              label={hosting.network_type || 'Unknown'} 
                              size="small" 
                              color="info"
                            />
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </TableContainer>
              </AccordionDetails>
            </Accordion>
          </Grid>
        )}

        {/* Services / Banners */}
        {hasServices && (
          <Grid item xs={12}>
            <Accordion>
              <AccordionSummary expandIcon={<ExpandMoreIcon />}>
                <Typography variant="h6">
                  <ServiceIcon sx={{ mr: 1, verticalAlign: 'middle' }} />
                  Services / Banners ({dnsData.services.length})
                </Typography>
              </AccordionSummary>
              <AccordionDetails>
                <TableContainer component={Paper} variant="outlined">
                  <Table size="small">
                    <TableHead>
                      <TableRow>
                        <TableCell>IP Address</TableCell>
                        <TableCell>Port</TableCell>
                        <TableCell>Service</TableCell>
                        <TableCell>Version</TableCell>
                        <TableCell>Banner</TableCell>
                        <TableCell>Status</TableCell>
                      </TableRow>
                    </TableHead>
                    <TableBody>
                      {dnsData.services.map((service, index) => (
                        <TableRow key={index}>
                          <TableCell>
                            <Chip 
                              label={service.ip} 
                              size="small" 
                              variant="outlined"
                            />
                          </TableCell>
                          <TableCell>
                            <Box display="flex" alignItems="center" gap={1}>
                              <RouterIcon fontSize="small" />
                              <Typography variant="body2" fontFamily="monospace">
                                {service.port}
                              </Typography>
                            </Box>
                          </TableCell>
                          <TableCell>
                            <Typography variant="body2" fontWeight="bold">
                              {service.service_name}
                            </Typography>
                          </TableCell>
                          <TableCell>
                            <Typography variant="body2">
                              {service.version || 'Unknown'}
                            </Typography>
                          </TableCell>
                          <TableCell>
                            <Typography 
                              variant="body2" 
                              fontFamily="monospace"
                              sx={{ 
                                maxWidth: 300, 
                                overflow: 'hidden', 
                                textOverflow: 'ellipsis',
                                whiteSpace: 'nowrap'
                              }}
                              title={service.banner}
                            >
                              {service.banner || 'No banner'}
                            </Typography>
                          </TableCell>
                          <TableCell>
                            <Chip 
                              label={service.status || 'Open'} 
                              size="small" 
                              color={service.status === 'Open' ? 'success' : 'default'}
                            />
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </TableContainer>
              </AccordionDetails>
            </Accordion>
          </Grid>
        )}
      </Grid>
    );
  };

  const renderPhishingAnalysis = (phishing) => {
    if (!phishing) return null;

    return (
      <Grid container spacing={3}>
        <Grid item xs={12} md={4}>
          <Card>
            <CardContent>
              <Box display="flex" alignItems="center" mb={1}>
                {phishing.is_suspicious ? <WarningIcon color="error" /> : <SafeIcon color="success" />}
                <Typography variant="h6" ml={1}>
                  Phishing Risk
                </Typography>
              </Box>
              <Chip 
                label={phishing.is_suspicious ? 'Suspicious' : 'Safe'}
                color={phishing.is_suspicious ? 'error' : 'success'}
              />
            </CardContent>
          </Card>
        </Grid>

        <Grid item xs={12} md={4}>
          <Card>
            <CardContent>
              <Typography variant="h6">Risk Score</Typography>
              <Typography variant="h4" color={phishing.score > 50 ? 'error' : 'success'}>
                {phishing.score}/100
              </Typography>
            </CardContent>
          </Card>
        </Grid>

        <Grid item xs={12} md={4}>
          <Card>
            <CardContent>
              <Typography variant="h6">Indicators</Typography>
              <Typography variant="h4">
                {phishing.indicators?.length || 0}
              </Typography>
            </CardContent>
          </Card>
        </Grid>

        {phishing.indicators && phishing.indicators.length > 0 && (
          <Grid item xs={12}>
            <Card>
              <CardContent>
                <Typography variant="h6" gutterBottom>
                  Suspicious Indicators
                </Typography>
                <Box display="flex" gap={1} flexWrap="wrap">
                  {phishing.indicators.map((indicator, index) => (
                    <Chip 
                      key={index}
                      label={indicator}
                      color="warning"
                      size="small"
                    />
                  ))}
                </Box>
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
                onClick={() => setDomain(item.domain)}
              >
                <ListItemIcon>
                  <DomainIcon />
                </ListItemIcon>
                <ListItemText
                  primary={item.domain}
                  secondary={
                    <Box>
                      <Typography variant="caption" display="block">
                        {item.timestamp}
                      </Typography>
                      <Box sx={{ display: 'flex', gap: 1, alignItems: 'center', mt: 0.5 }}>
                        <Chip 
                          icon={<SubdomainIcon />} 
                          label={item.subdomainCount} 
                          size="small" 
                          color="primary" 
                        />
                        <Chip 
                          icon={<HostIcon />} 
                          label={item.hostCount} 
                          size="small" 
                          color="secondary" 
                        />
                      </Box>
                    </Box>
                  }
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
        <NetworkIcon sx={{ mr: 1, verticalAlign: 'middle' }} />
        Domain Intelligence
      </Typography>
      <Typography variant="body1" color="textSecondary" gutterBottom>
        Comprehensive domain reconnaissance and DNS analysis powered by DNSDumpster
      </Typography>

      <Grid container spacing={3}>
        {/* Search Interface */}
        <Grid item xs={12} lg={8}>
          <Card>
            <CardContent>
              <Typography variant="h6" gutterBottom>
                <DnsIcon sx={{ mr: 1, verticalAlign: 'middle' }} />
                Domain Analysis
              </Typography>
              
              <Box display="flex" gap={2} mb={2}>
                <TextField
                  fullWidth
                  placeholder="Enter domain name (e.g., example.com)"
                  value={domain}
                  onChange={(e) => setDomain(e.target.value)}
                  onKeyPress={handleKeyPress}
                  disabled={loading}
                  variant="outlined"
                />
                <Button
                  variant="contained"
                  startIcon={loading ? <CircularProgress size={20} /> : <SearchIcon />}
                  onClick={handleSearch}
                  disabled={loading}
                  size="large"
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
                  
                  {/* DNS Reconnaissance Results */}
                  <Typography variant="h5" gutterBottom>
                    <DatabaseIcon sx={{ mr: 1, verticalAlign: 'middle' }} />
                    DNS Reconnaissance
                  </Typography>
                  {renderDNSRecords(results.details?.dnsdumpster)}
                  
                  {/* Phishing Analysis */}
                  {results.details?.phishing && (
                    <Box mt={4}>
                      <Typography variant="h5" gutterBottom>
                        <SecurityIcon sx={{ mr: 1, verticalAlign: 'middle' }} />
                        Phishing Analysis
                      </Typography>
                      {renderPhishingAnalysis(results.details.phishing)}
                    </Box>
                  )}
                </Box>
              )}
            </CardContent>
          </Card>
        </Grid>

        {/* Sidebar */}
        <Grid item xs={12} lg={4}>
          {renderSearchHistory()}
          
          {/* Info Card */}
          <Card sx={{ mt: 2 }}>
            <CardContent>
              <Typography variant="h6" gutterBottom>
                <InfoIcon sx={{ mr: 1, verticalAlign: 'middle' }} />
                About Domain Intelligence
              </Typography>
              <Typography variant="body2" paragraph>
                Comprehensive domain reconnaissance powered by DNSDumpster including:
              </Typography>
              <List dense>
                <ListItem>
                  <ListItemIcon>
                    <SubdomainIcon fontSize="small" />
                  </ListItemIcon>
                  <ListItemText primary="Subdomain enumeration" />
                </ListItem>
                <ListItem>
                  <ListItemIcon>
                    <ARecordIcon fontSize="small" />
                  </ListItemIcon>
                  <ListItemText primary="A Records (subdomains from dataset)" />
                </ListItem>
                <ListItem>
                  <ListItemIcon>
                    <NsIcon fontSize="small" />
                  </ListItemIcon>
                  <ListItemText primary="NS Records (Name servers)" />
                </ListItem>
                <ListItem>
                  <ListItemIcon>
                    <MxIcon fontSize="small" />
                  </ListItemIcon>
                  <ListItemText primary="MX Records (Mail servers)" />
                </ListItem>
                <ListItem>
                  <ListItemIcon>
                    <TxtIcon fontSize="small" />
                  </ListItemIcon>
                  <ListItemText primary="TXT Records (Text records)" />
                </ListItem>
                <ListItem>
                  <ListItemIcon>
                    <HostIcon fontSize="small" />
                  </ListItemIcon>
                  <ListItemText primary="Host records with ASN & geolocation" />
                </ListItem>
                <ListItem>
                  <ListItemIcon>
                    <LocationIcon fontSize="small" />
                  </ListItemIcon>
                  <ListItemText primary="System locations & ISP information" />
                </ListItem>
                <ListItem>
                  <ListItemIcon>
                    <HostingIcon fontSize="small" />
                  </ListItemIcon>
                  <ListItemText primary="Hosting providers & networks" />
                </ListItem>
                <ListItem>
                  <ListItemIcon>
                    <ServiceIcon fontSize="small" />
                  </ListItemIcon>
                  <ListItemText primary="Open services & port banners" />
                </ListItem>
                <ListItem>
                  <ListItemIcon>
                    <SecurityIcon fontSize="small" />
                  </ListItemIcon>
                  <ListItemText primary="Phishing risk assessment" />
                </ListItem>
              </List>
              <Typography variant="body2" color="textSecondary" sx={{ mt: 2 }}>
                Powered by DNSDumpster.com - Open Source Intelligence for Networks
              </Typography>
            </CardContent>
          </Card>
        </Grid>
      </Grid>
    </Box>
  );
}

export default DomainIntelligence;