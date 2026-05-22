import React, { useState, useEffect, useCallback } from 'react';
import {
  Box,
  Card,
  CardContent,
  Typography,
  Grid,
  TextField,
  Button,
  Switch,
  FormControlLabel,
  FormControl,
  InputLabel,
  Select,
  MenuItem,
  Divider,
  List,
  ListItem,
  ListItemText,
  ListItemSecondaryAction,
  IconButton,
  Dialog,
  DialogTitle,
  DialogContent,
  DialogActions,
  Alert,
  Snackbar,
  useTheme,
  useMediaQuery,
  Slider,
} from '@mui/material';
import {
  Security as SecurityIcon,
  NetworkWifi as NetworkIcon,
  Notifications as NotificationsIcon,
  Storage as StorageIcon,
  Speed as SpeedIcon,
  Save as SaveIcon,
  RestoreFromTrash as ResetIcon,
  Delete as DeleteIcon,
  Add as AddIcon,
  Palette as ThemeIcon,
} from '@mui/icons-material';

function Settings() {
  const theme = useTheme();
  const isMobile = useMediaQuery(theme.breakpoints.down('md'));
  
  const [settings, setSettings] = useState({
    // Network Settings
    interface: 'eth0',
    promiscuous_mode: true,
    buffer_size: 1024,
    capture_filter: '',
    
    // Security Settings
    threat_detection: true,
    auto_block: false,
    block_duration: 3600,
    whitelist_enabled: true,
    
    // Notification Settings
    email_alerts: true,
    email_address: '',
    sms_alerts: false,
    desktop_notifications: true,
    alert_threshold: 'medium',
    
    // Storage Settings
    max_log_size: 1000,
    retention_days: 30,
    auto_cleanup: true,
    backup_enabled: false,
    
    // Performance Settings
    refresh_interval: 5,
    max_packets_display: 1000,
    chart_animation: true,
    
    // UI Settings
    theme_mode: 'light',
    compact_mode: false,
    show_tooltips: true,
    language: 'en',
  });
  
  const interfaces = ['eth0', 'wlan0', 'lo'];
  const [whitelistDialog, setWhitelistDialog] = useState(false);
  const [whitelistItems, setWhitelistItems] = useState([
    { id: 1, ip: '192.168.1.1', description: 'Router' },
    { id: 2, ip: '10.0.0.1', description: 'Gateway' },
    { id: 3, ip: '8.8.8.8', description: 'Google DNS' },
  ]);
  const [newWhitelistItem, setNewWhitelistItem] = useState({ ip: '', description: '' });
  const [snackbar, setSnackbar] = useState({ open: false, message: '', severity: 'success' });
  const [unsavedChanges, setUnsavedChanges] = useState(false);

  const loadSettings = useCallback(async () => {
    try {
      // In a real app, this would fetch from an API
      const savedSettings = localStorage.getItem('netwatcher_settings');
      if (savedSettings) {
        setSettings(prev => ({ ...prev, ...JSON.parse(savedSettings) }));
      }
    } catch (error) {
      console.error('Failed to load settings:', error);
    }
  }, []);

  useEffect(() => {
    loadSettings();
  }, [loadSettings]);

  const handleSettingChange = (key, value) => {
    setSettings(prev => ({ ...prev, [key]: value }));
    setUnsavedChanges(true);
  };

  const handleSaveSettings = async () => {
    try {
      localStorage.setItem('netwatcher_settings', JSON.stringify(settings));
      setUnsavedChanges(false);
      showSnackbar('Settings saved successfully', 'success');
    } catch (error) {
      console.error('Failed to save settings:', error);
      showSnackbar('Failed to save settings', 'error');
    }
  };

  const handleResetSettings = () => {
    const defaultSettings = {
      interface: 'eth0',
      promiscuous_mode: true,
      buffer_size: 1024,
      capture_filter: '',
      threat_detection: true,
      auto_block: false,
      block_duration: 3600,
      whitelist_enabled: true,
      email_alerts: true,
      email_address: '',
      sms_alerts: false,
      desktop_notifications: true,
      alert_threshold: 'medium',
      max_log_size: 1000,
      retention_days: 30,
      auto_cleanup: true,
      backup_enabled: false,
      refresh_interval: 5,
      max_packets_display: 1000,
      chart_animation: true,
      theme_mode: 'light',
      compact_mode: false,
      show_tooltips: true,
      language: 'en',
    };
    setSettings(defaultSettings);
    setUnsavedChanges(true);
    showSnackbar('Settings reset to defaults', 'info');
  };

  const handleAddWhitelistItem = () => {
    if (newWhitelistItem.ip.trim()) {
      const newItem = {
        id: Date.now(),
        ip: newWhitelistItem.ip.trim(),
        description: newWhitelistItem.description.trim() || 'No description',
      };
      setWhitelistItems([...whitelistItems, newItem]);
      setNewWhitelistItem({ ip: '', description: '' });
      showSnackbar('IP address added to whitelist', 'success');
    }
  };

  const handleRemoveWhitelistItem = (id) => {
    setWhitelistItems(whitelistItems.filter(item => item.id !== id));
    showSnackbar('IP address removed from whitelist', 'info');
  };

  const showSnackbar = (message, severity) => {
    setSnackbar({ open: true, message, severity });
  };

  return (
    <Box>
      {/* Header */}
      <Box display="flex" justifyContent="space-between" alignItems="center" mb={3}>
        <Box>
          <Typography variant={isMobile ? "h5" : "h4"} fontWeight="bold" gutterBottom>
            Settings
          </Typography>
          <Typography variant="body1" color="textSecondary">
            Configure NetWatcher preferences and behavior
          </Typography>
        </Box>
        
        <Box display="flex" gap={1}>
          <Button
            variant="outlined"
            startIcon={<ResetIcon />}
            onClick={handleResetSettings}
            size={isMobile ? "small" : "medium"}
          >
            Reset
          </Button>
          <Button
            variant="contained"
            startIcon={<SaveIcon />}
            onClick={handleSaveSettings}
            disabled={!unsavedChanges}
            size={isMobile ? "small" : "medium"}
          >
            Save Changes
          </Button>
        </Box>
      </Box>

      {unsavedChanges && (
        <Alert severity="warning" sx={{ mb: 3 }}>
          You have unsaved changes. Don't forget to save your settings.
        </Alert>
      )}

      <Grid container spacing={3}>
        {/* Network Settings */}
        <Grid item xs={12} md={6}>
          <Card elevation={2}>
            <CardContent>
              <Box display="flex" alignItems="center" gap={1} mb={2}>
                <NetworkIcon color="primary" />
                <Typography variant="h6" fontWeight="bold">
                  Network Configuration
                </Typography>
              </Box>
              
              <Grid container spacing={2}>
                <Grid item xs={12}>
                  <FormControl fullWidth size="small">
                    <InputLabel>Network Interface</InputLabel>
                    <Select
                      value={settings.interface}
                      label="Network Interface"
                      onChange={(e) => handleSettingChange('interface', e.target.value)}
                    >
                      {interfaces.map(iface => (
                        <MenuItem key={iface} value={iface}>{iface}</MenuItem>
                      ))}
                    </Select>
                  </FormControl>
                </Grid>
                
                <Grid item xs={12}>
                  <TextField
                    fullWidth
                    size="small"
                    label="Capture Filter"
                    value={settings.capture_filter}
                    onChange={(e) => handleSettingChange('capture_filter', e.target.value)}
                    placeholder="e.g., tcp port 80"
                    helperText="BPF filter expression (optional)"
                  />
                </Grid>
                
                <Grid item xs={12}>
                  <Typography variant="body2" color="textSecondary" gutterBottom>
                    Buffer Size: {settings.buffer_size} MB
                  </Typography>
                  <Slider
                    value={settings.buffer_size}
                    onChange={(e, value) => handleSettingChange('buffer_size', value)}
                    min={64}
                    max={4096}
                    step={64}
                    marks={[
                      { value: 64, label: '64MB' },
                      { value: 1024, label: '1GB' },
                      { value: 4096, label: '4GB' },
                    ]}
                  />
                </Grid>
                
                <Grid item xs={12}>
                  <FormControlLabel
                    control={
                      <Switch
                        checked={settings.promiscuous_mode}
                        onChange={(e) => handleSettingChange('promiscuous_mode', e.target.checked)}
                      />
                    }
                    label="Promiscuous Mode"
                  />
                  <Typography variant="body2" color="textSecondary">
                    Capture all packets on the network segment
                  </Typography>
                </Grid>
              </Grid>
            </CardContent>
          </Card>
        </Grid>

        {/* Security Settings */}
        <Grid item xs={12} md={6}>
          <Card elevation={2}>
            <CardContent>
              <Box display="flex" alignItems="center" gap={1} mb={2}>
                <SecurityIcon color="primary" />
                <Typography variant="h6" fontWeight="bold">
                  Security Settings
                </Typography>
              </Box>
              
              <Grid container spacing={2}>
                <Grid item xs={12}>
                  <FormControlLabel
                    control={
                      <Switch
                        checked={settings.threat_detection}
                        onChange={(e) => handleSettingChange('threat_detection', e.target.checked)}
                      />
                    }
                    label="Enable Threat Detection"
                  />
                </Grid>
                
                <Grid item xs={12}>
                  <FormControlLabel
                    control={
                      <Switch
                        checked={settings.auto_block}
                        onChange={(e) => handleSettingChange('auto_block', e.target.checked)}
                      />
                    }
                    label="Auto-block Malicious IPs"
                  />
                </Grid>
                
                <Grid item xs={12}>
                  <TextField
                    fullWidth
                    size="small"
                    type="number"
                    label="Block Duration (seconds)"
                    value={settings.block_duration}
                    onChange={(e) => handleSettingChange('block_duration', parseInt(e.target.value))}
                    disabled={!settings.auto_block}
                  />
                </Grid>
                
                <Grid item xs={12}>
                  <Box display="flex" justifyContent="space-between" alignItems="center">
                    <FormControlLabel
                      control={
                        <Switch
                          checked={settings.whitelist_enabled}
                          onChange={(e) => handleSettingChange('whitelist_enabled', e.target.checked)}
                        />
                      }
                      label="Enable IP Whitelist"
                    />
                    <Button
                      size="small"
                      variant="outlined"
                      onClick={() => setWhitelistDialog(true)}
                      disabled={!settings.whitelist_enabled}
                    >
                      Manage
                    </Button>
                  </Box>
                </Grid>
              </Grid>
            </CardContent>
          </Card>
        </Grid>

        {/* Notification Settings */}
        <Grid item xs={12} md={6}>
          <Card elevation={2}>
            <CardContent>
              <Box display="flex" alignItems="center" gap={1} mb={2}>
                <NotificationsIcon color="primary" />
                <Typography variant="h6" fontWeight="bold">
                  Notifications
                </Typography>
              </Box>
              
              <Grid container spacing={2}>
                <Grid item xs={12}>
                  <FormControlLabel
                    control={
                      <Switch
                        checked={settings.email_alerts}
                        onChange={(e) => handleSettingChange('email_alerts', e.target.checked)}
                      />
                    }
                    label="Email Alerts"
                  />
                </Grid>
                
                <Grid item xs={12}>
                  <TextField
                    fullWidth
                    size="small"
                    type="email"
                    label="Email Address"
                    value={settings.email_address}
                    onChange={(e) => handleSettingChange('email_address', e.target.value)}
                    disabled={!settings.email_alerts}
                  />
                </Grid>
                
                <Grid item xs={12}>
                  <FormControlLabel
                    control={
                      <Switch
                        checked={settings.desktop_notifications}
                        onChange={(e) => handleSettingChange('desktop_notifications', e.target.checked)}
                      />
                    }
                    label="Desktop Notifications"
                  />
                </Grid>
                
                <Grid item xs={12}>
                  <FormControl fullWidth size="small">
                    <InputLabel>Alert Threshold</InputLabel>
                    <Select
                      value={settings.alert_threshold}
                      label="Alert Threshold"
                      onChange={(e) => handleSettingChange('alert_threshold', e.target.value)}
                    >
                      <MenuItem value="low">Low and above</MenuItem>
                      <MenuItem value="medium">Medium and above</MenuItem>
                      <MenuItem value="high">High and above</MenuItem>
                      <MenuItem value="critical">Critical only</MenuItem>
                    </Select>
                  </FormControl>
                </Grid>
              </Grid>
            </CardContent>
          </Card>
        </Grid>

        {/* Storage Settings */}
        <Grid item xs={12} md={6}>
          <Card elevation={2}>
            <CardContent>
              <Box display="flex" alignItems="center" gap={1} mb={2}>
                <StorageIcon color="primary" />
                <Typography variant="h6" fontWeight="bold">
                  Data Storage
                </Typography>
              </Box>
              
              <Grid container spacing={2}>
                <Grid item xs={12}>
                  <TextField
                    fullWidth
                    size="small"
                    type="number"
                    label="Max Log Size (MB)"
                    value={settings.max_log_size}
                    onChange={(e) => handleSettingChange('max_log_size', parseInt(e.target.value))}
                  />
                </Grid>
                
                <Grid item xs={12}>
                  <TextField
                    fullWidth
                    size="small"
                    type="number"
                    label="Retention Period (days)"
                    value={settings.retention_days}
                    onChange={(e) => handleSettingChange('retention_days', parseInt(e.target.value))}
                  />
                </Grid>
                
                <Grid item xs={12}>
                  <FormControlLabel
                    control={
                      <Switch
                        checked={settings.auto_cleanup}
                        onChange={(e) => handleSettingChange('auto_cleanup', e.target.checked)}
                      />
                    }
                    label="Auto-cleanup Old Data"
                  />
                </Grid>
                
                <Grid item xs={12}>
                  <FormControlLabel
                    control={
                      <Switch
                        checked={settings.backup_enabled}
                        onChange={(e) => handleSettingChange('backup_enabled', e.target.checked)}
                      />
                    }
                    label="Enable Automatic Backups"
                  />
                </Grid>
              </Grid>
            </CardContent>
          </Card>
        </Grid>

        {/* Performance Settings */}
        <Grid item xs={12} md={6}>
          <Card elevation={2}>
            <CardContent>
              <Box display="flex" alignItems="center" gap={1} mb={2}>
                <SpeedIcon color="primary" />
                <Typography variant="h6" fontWeight="bold">
                  Performance
                </Typography>
              </Box>
              
              <Grid container spacing={2}>
                <Grid item xs={12}>
                  <TextField
                    fullWidth
                    size="small"
                    type="number"
                    label="Refresh Interval (seconds)"
                    value={settings.refresh_interval}
                    onChange={(e) => handleSettingChange('refresh_interval', parseInt(e.target.value))}
                    inputProps={{ min: 1, max: 60 }}
                  />
                </Grid>
                
                <Grid item xs={12}>
                  <TextField
                    fullWidth
                    size="small"
                    type="number"
                    label="Max Packets to Display"
                    value={settings.max_packets_display}
                    onChange={(e) => handleSettingChange('max_packets_display', parseInt(e.target.value))}
                  />
                </Grid>
                
                <Grid item xs={12}>
                  <FormControlLabel
                    control={
                      <Switch
                        checked={settings.chart_animation}
                        onChange={(e) => handleSettingChange('chart_animation', e.target.checked)}
                      />
                    }
                    label="Chart Animations"
                  />
                </Grid>
              </Grid>
            </CardContent>
          </Card>
        </Grid>

        {/* UI Settings */}
        <Grid item xs={12} md={6}>
          <Card elevation={2}>
            <CardContent>
              <Box display="flex" alignItems="center" gap={1} mb={2}>
                <ThemeIcon color="primary" />
                <Typography variant="h6" fontWeight="bold">
                  User Interface
                </Typography>
              </Box>
              
              <Grid container spacing={2}>
                <Grid item xs={12}>
                  <FormControl fullWidth size="small">
                    <InputLabel>Theme</InputLabel>
                    <Select
                      value={settings.theme_mode}
                      label="Theme"
                      onChange={(e) => handleSettingChange('theme_mode', e.target.value)}
                    >
                      <MenuItem value="light">Light</MenuItem>
                      <MenuItem value="dark">Dark</MenuItem>
                      <MenuItem value="auto">Auto</MenuItem>
                    </Select>
                  </FormControl>
                </Grid>
                
                <Grid item xs={12}>
                  <FormControl fullWidth size="small">
                    <InputLabel>Language</InputLabel>
                    <Select
                      value={settings.language}
                      label="Language"
                      onChange={(e) => handleSettingChange('language', e.target.value)}
                    >
                      <MenuItem value="en">English</MenuItem>
                      <MenuItem value="es">Español</MenuItem>
                      <MenuItem value="fr">Français</MenuItem>
                      <MenuItem value="de">Deutsch</MenuItem>
                    </Select>
                  </FormControl>
                </Grid>
                
                <Grid item xs={12}>
                  <FormControlLabel
                    control={
                      <Switch
                        checked={settings.compact_mode}
                        onChange={(e) => handleSettingChange('compact_mode', e.target.checked)}
                      />
                    }
                    label="Compact Mode"
                  />
                </Grid>
                
                <Grid item xs={12}>
                  <FormControlLabel
                    control={
                      <Switch
                        checked={settings.show_tooltips}
                        onChange={(e) => handleSettingChange('show_tooltips', e.target.checked)}
                      />
                    }
                    label="Show Tooltips"
                  />
                </Grid>
              </Grid>
            </CardContent>
          </Card>
        </Grid>
      </Grid>

      {/* IP Whitelist Dialog */}
      <Dialog 
        open={whitelistDialog} 
        onClose={() => setWhitelistDialog(false)}
        maxWidth="sm"
        fullWidth
        fullScreen={isMobile}
      >
        <DialogTitle>
          Manage IP Whitelist
        </DialogTitle>
        <DialogContent>
          <Box mb={2}>
            <Grid container spacing={2}>
              <Grid item xs={12} sm={6}>
                <TextField
                  fullWidth
                  size="small"
                  label="IP Address"
                  value={newWhitelistItem.ip}
                  onChange={(e) => setNewWhitelistItem({ ...newWhitelistItem, ip: e.target.value })}
                  placeholder="192.168.1.100"
                />
              </Grid>
              <Grid item xs={12} sm={6}>
                <TextField
                  fullWidth
                  size="small"
                  label="Description"
                  value={newWhitelistItem.description}
                  onChange={(e) => setNewWhitelistItem({ ...newWhitelistItem, description: e.target.value })}
                  placeholder="Device description"
                />
              </Grid>
              <Grid item xs={12}>
                <Button
                  variant="contained"
                  startIcon={<AddIcon />}
                  onClick={handleAddWhitelistItem}
                  disabled={!newWhitelistItem.ip.trim()}
                >
                  Add to Whitelist
                </Button>
              </Grid>
            </Grid>
          </Box>
          
          <Divider sx={{ my: 2 }} />
          
          <List>
            {whitelistItems.map((item) => (
              <ListItem key={item.id}>
                <ListItemText
                  primary={
                    <Typography variant="body1" fontFamily="monospace">
                      {item.ip}
                    </Typography>
                  }
                  secondary={item.description}
                />
                <ListItemSecondaryAction>
                  <IconButton 
                    edge="end" 
                    onClick={() => handleRemoveWhitelistItem(item.id)}
                    color="error"
                  >
                    <DeleteIcon />
                  </IconButton>
                </ListItemSecondaryAction>
              </ListItem>
            ))}
          </List>
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setWhitelistDialog(false)}>Close</Button>
        </DialogActions>
      </Dialog>

      {/* Success/Error Snackbar */}
      <Snackbar
        open={snackbar.open}
        autoHideDuration={4000}
        onClose={() => setSnackbar({ ...snackbar, open: false })}
      >
        <Alert 
          onClose={() => setSnackbar({ ...snackbar, open: false })} 
          severity={snackbar.severity}
        >
          {snackbar.message}
        </Alert>
      </Snackbar>
    </Box>
  );
}

export default Settings;
