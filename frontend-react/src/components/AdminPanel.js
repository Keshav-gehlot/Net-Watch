import React, { useState, useEffect } from 'react';
import {
  Box,
  Grid,
  Card,
  CardContent,
  Typography,
  Button,
  List,
  ListItem,
  ListItemText,
  Switch,
  Dialog,
  DialogTitle,
  DialogContent,
  DialogActions,
  TextField,
  Alert,
  Chip,
  Tabs,
  Tab,
  IconButton,
  Paper,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  FormControl,
  InputLabel,
  Select,
  MenuItem,
} from '@mui/material';
import {
  AdminPanelSettings as AdminIcon,
  NetworkCheck as NetworkIcon,
  Speed as SpeedIcon,
  Settings as SettingsIcon,
  Refresh as RefreshIcon,
  Delete as DeleteIcon,
  Add as AddIcon,
  Shield as ShieldIcon,
  Computer as ComputerIcon,
} from '@mui/icons-material';
import { apiService } from '../services/api';

function AdminPanel() {
  const [activeTab, setActiveTab] = useState(0);
  const [services, setServices] = useState([]);
  const [networkInterfaces, setNetworkInterfaces] = useState([]);
  const [systemInfo, setSystemInfo] = useState({});
  const [firewallRules, setFirewallRules] = useState([]);
  const [loading, setLoading] = useState(false);
  const [dialogOpen, setDialogOpen] = useState(false);
  const [newRule, setNewRule] = useState({ ip: '', port: '', action: 'block', description: '' });

  useEffect(() => {
    fetchAdminData();
  }, []);

  const fetchAdminData = async () => {
    setLoading(true);
    try {
      const [servicesData, interfacesData, systemData, rulesData] = await Promise.all([
        apiService.getSystemServices(),
        apiService.getNetworkInterfaces(),
        apiService.getSystemInfo(),
        apiService.getFirewallRules(),
      ]);
      
      setServices(servicesData);
      setNetworkInterfaces(interfacesData);
      setSystemInfo(systemData);
      setFirewallRules(rulesData);
    } catch (error) {
      console.error('Failed to fetch admin data:', error);
    } finally {
      setLoading(false);
    }
  };

  const handleServiceToggle = async (serviceName, enabled) => {
    try {
      if (enabled) {
        await apiService.startService(serviceName);
      } else {
        await apiService.stopService(serviceName);
      }
      fetchAdminData();
    } catch (error) {
      console.error(`Failed to ${enabled ? 'start' : 'stop'} service:`, error);
    }
  };

  const handleTabChange = (event, newValue) => {
    setActiveTab(newValue);
  };

  const handleAddFirewallRule = async () => {
    try {
      await apiService.addFirewallRule(newRule);
      setNewRule({ ip: '', port: '', action: 'block', description: '' });
      setDialogOpen(false);
      fetchAdminData();
    } catch (error) {
      console.error('Failed to add firewall rule:', error);
    }
  };

  const handleDeleteFirewallRule = async (ruleId) => {
    try {
      await apiService.deleteFirewallRule(ruleId);
      fetchAdminData();
    } catch (error) {
      console.error('Failed to delete firewall rule:', error);
    }
  };

  const SystemServicesTab = () => (
    <Box>
      <Box display="flex" justifyContent="space-between" alignItems="center" mb={3}>
        <Typography variant="h6">System Services</Typography>
        <Button
          startIcon={<RefreshIcon />}
          onClick={fetchAdminData}
          disabled={loading}
        >
          Refresh
        </Button>
      </Box>
      
      <Grid container spacing={2}>
        {services.map((service, index) => (
          <Grid item xs={12} md={6} key={index}>
            <Card>
              <CardContent>
                <Box display="flex" justifyContent="space-between" alignItems="center">
                  <Box>
                    <Typography variant="h6">{service.name}</Typography>
                    <Typography variant="body2" color="textSecondary">
                      {service.description}
                    </Typography>
                    <Chip
                      label={service.status}
                      color={service.status === 'running' ? 'success' : 'error'}
                      size="small"
                      sx={{ mt: 1 }}
                    />
                  </Box>
                  <Switch
                    checked={service.status === 'running'}
                    onChange={(e) => handleServiceToggle(service.name, e.target.checked)}
                    color="primary"
                  />
                </Box>
              </CardContent>
            </Card>
          </Grid>
        ))}
      </Grid>
    </Box>
  );

  const NetworkTab = () => (
    <Box>
      <Typography variant="h6" gutterBottom>Network Interfaces</Typography>
      
      <Grid container spacing={2}>
        {networkInterfaces.map((iface, index) => (
          <Grid item xs={12} md={6} key={index}>
            <Card>
              <CardContent>
                <Box display="flex" alignItems="center" mb={2}>
                  <NetworkIcon sx={{ mr: 1 }} />
                  <Typography variant="h6">{iface.name}</Typography>
                  <Chip
                    label={iface.status}
                    color={iface.status === 'up' ? 'success' : 'error'}
                    size="small"
                    sx={{ ml: 2 }}
                  />
                </Box>
                <Typography variant="body2" color="textSecondary">
                  IP: {iface.ip || 'N/A'}
                </Typography>
                <Typography variant="body2" color="textSecondary">
                  MAC: {iface.mac || 'N/A'}
                </Typography>
                <Typography variant="body2" color="textSecondary">
                  Speed: {iface.speed || 'Unknown'}
                </Typography>
              </CardContent>
            </Card>
          </Grid>
        ))}
      </Grid>
    </Box>
  );

  const SecurityTab = () => (
    <Box>
      <Box display="flex" justifyContent="space-between" alignItems="center" mb={3}>
        <Typography variant="h6">Firewall Rules</Typography>
        <Button
          startIcon={<AddIcon />}
          variant="contained"
          onClick={() => setDialogOpen(true)}
        >
          Add Rule
        </Button>
      </Box>

      <TableContainer component={Paper}>
        <Table>
          <TableHead>
            <TableRow>
              <TableCell>Rule ID</TableCell>
              <TableCell>IP Address</TableCell>
              <TableCell>Port</TableCell>
              <TableCell>Action</TableCell>
              <TableCell>Description</TableCell>
              <TableCell>Actions</TableCell>
            </TableRow>
          </TableHead>
          <TableBody>
            {firewallRules.map((rule, index) => (
              <TableRow key={index}>
                <TableCell>{rule.id || index + 1}</TableCell>
                <TableCell>{rule.ip}</TableCell>
                <TableCell>{rule.port}</TableCell>
                <TableCell>
                  <Chip
                    label={rule.action}
                    color={rule.action === 'block' ? 'error' : 'success'}
                    size="small"
                  />
                </TableCell>
                <TableCell>{rule.description}</TableCell>
                <TableCell>
                  <IconButton
                    size="small"
                    color="error"
                    onClick={() => handleDeleteFirewallRule(rule.id)}
                  >
                    <DeleteIcon />
                  </IconButton>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </TableContainer>

      <Dialog open={dialogOpen} onClose={() => setDialogOpen(false)} maxWidth="sm" fullWidth>
        <DialogTitle>Add Firewall Rule</DialogTitle>
        <DialogContent>
          <Box sx={{ display: 'flex', flexDirection: 'column', gap: 2, mt: 1 }}>
            <TextField
              label="IP Address"
              value={newRule.ip}
              onChange={(e) => setNewRule({ ...newRule, ip: e.target.value })}
              placeholder="192.168.1.100 or 0.0.0.0/0"
              fullWidth
            />
            <TextField
              label="Port"
              value={newRule.port}
              onChange={(e) => setNewRule({ ...newRule, port: e.target.value })}
              placeholder="80, 443, 22-25, or *"
              fullWidth
            />
            <FormControl fullWidth>
              <InputLabel>Action</InputLabel>
              <Select
                value={newRule.action}
                label="Action"
                onChange={(e) => setNewRule({ ...newRule, action: e.target.value })}
              >
                <MenuItem value="block">Block</MenuItem>
                <MenuItem value="allow">Allow</MenuItem>
              </Select>
            </FormControl>
            <TextField
              label="Description"
              value={newRule.description}
              onChange={(e) => setNewRule({ ...newRule, description: e.target.value })}
              placeholder="Rule description"
              fullWidth
              multiline
              rows={2}
            />
          </Box>
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setDialogOpen(false)}>Cancel</Button>
          <Button onClick={handleAddFirewallRule} variant="contained">
            Add Rule
          </Button>
        </DialogActions>
      </Dialog>
    </Box>
  );

  const SystemInfoTab = () => (
    <Box>
      <Typography variant="h6" gutterBottom>System Information</Typography>
      
      <Grid container spacing={3}>
        <Grid item xs={12} md={6}>
          <Card>
            <CardContent>
              <Box display="flex" alignItems="center" mb={2}>
                <ComputerIcon sx={{ mr: 1 }} />
                <Typography variant="h6">System Details</Typography>
              </Box>
              <List dense>
                <ListItem>
                  <ListItemText 
                    primary="Operating System" 
                    secondary={systemInfo.os || 'Unknown'} 
                  />
                </ListItem>
                <ListItem>
                  <ListItemText 
                    primary="Architecture" 
                    secondary={systemInfo.architecture || 'Unknown'} 
                  />
                </ListItem>
                <ListItem>
                  <ListItemText 
                    primary="Hostname" 
                    secondary={systemInfo.hostname || 'Unknown'} 
                  />
                </ListItem>
                <ListItem>
                  <ListItemText 
                    primary="Uptime" 
                    secondary={systemInfo.uptime || 'Unknown'} 
                  />
                </ListItem>
              </List>
            </CardContent>
          </Card>
        </Grid>
        
        <Grid item xs={12} md={6}>
          <Card>
            <CardContent>
              <Box display="flex" alignItems="center" mb={2}>
                <SpeedIcon sx={{ mr: 1 }} />
                <Typography variant="h6">Performance</Typography>
              </Box>
              <List dense>
                <ListItem>
                  <ListItemText 
                    primary="CPU Usage" 
                    secondary={`${systemInfo.cpu_usage || 0}%`} 
                  />
                </ListItem>
                <ListItem>
                  <ListItemText 
                    primary="Memory Usage" 
                    secondary={`${systemInfo.memory_usage || 0}%`} 
                  />
                </ListItem>
                <ListItem>
                  <ListItemText 
                    primary="Disk Usage" 
                    secondary={`${systemInfo.disk_usage || 0}%`} 
                  />
                </ListItem>
                <ListItem>
                  <ListItemText 
                    primary="Network Load" 
                    secondary={systemInfo.network_load || 'Unknown'} 
                  />
                </ListItem>
              </List>
            </CardContent>
          </Card>
        </Grid>
      </Grid>
    </Box>
  );

  return (
    <Box>
      <Box display="flex" alignItems="center" mb={3}>
        <AdminIcon sx={{ mr: 2, fontSize: 32, color: 'primary.main' }} />
        <Box>
          <Typography variant="h4" fontWeight="bold">
            Admin Panel
          </Typography>
          <Typography variant="body1" color="textSecondary">
            System administration and security management
          </Typography>
        </Box>
      </Box>

      <Alert severity="warning" sx={{ mb: 3 }}>
        <Typography variant="body2">
          <strong>Admin Access:</strong> You have elevated privileges. Use these tools carefully as they can affect system security and performance.
        </Typography>
      </Alert>

      <Paper sx={{ width: '100%' }}>
        <Box sx={{ borderBottom: 1, borderColor: 'divider' }}>
          <Tabs value={activeTab} onChange={handleTabChange}>
            <Tab icon={<SettingsIcon />} label="Services" />
            <Tab icon={<NetworkIcon />} label="Network" />
            <Tab icon={<ShieldIcon />} label="Security" />
            <Tab icon={<ComputerIcon />} label="System Info" />
          </Tabs>
        </Box>

        <Box p={3}>
          {activeTab === 0 && <SystemServicesTab />}
          {activeTab === 1 && <NetworkTab />}
          {activeTab === 2 && <SecurityTab />}
          {activeTab === 3 && <SystemInfoTab />}
        </Box>
      </Paper>
    </Box>
  );
}

export default AdminPanel;