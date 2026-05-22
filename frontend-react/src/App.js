import React, { useState, useEffect } from 'react';
import {
  Box,
  AppBar,
  Toolbar,
  Typography,
  Container,
  Paper,
  IconButton,
  Badge,
  Chip,
  useTheme,
  useMediaQuery,
  Drawer,
  List,
  ListItem,
  ListItemIcon,
  ListItemText,
  ListItemButton,
  Divider,
  Alert,
  Snackbar,
  Button,
} from '@mui/material';
import {
  Menu as MenuIcon,
  Security as SecurityIcon,
  Dashboard as DashboardIcon,
  NetworkCheck as NetworkIcon,
  BugReport as ThreatIcon,
  Analytics as AnalyticsIcon,
  Settings as SettingsIcon,
  AdminPanelSettings as AdminPanelSettingsIcon,
  Notifications as NotificationsIcon,
  Shield as ShieldIcon,
  Speed as SpeedIcon,
  Storage as StorageIcon,
  Logout as LogoutIcon,
} from '@mui/icons-material';
import { Routes, Route, useNavigate, useLocation } from 'react-router-dom';

// Import components
import Dashboard from './components/Dashboard';
import NetworkMonitor from './components/NetworkMonitor';
import ThreatIntel from './components/ThreatIntel';
import Analytics from './components/Analytics';
import AdminPanel from './components/AdminPanel';
import Settings from './components/Settings';
import ThreatAnalyzer from './components/ThreatAnalyzer';
import DomainIntelligence from './components/DomainIntelligence';
import FileAnalyzer from './components/FileAnalyzer';
import Login from './components/Login';

// API Service
import { apiService } from './services/api';

const drawerWidth = 280;

const menuItems = [
  { text: 'Dashboard', icon: <DashboardIcon />, path: '/' },
  { text: 'Network Monitor', icon: <NetworkIcon />, path: '/network' },
  { text: 'Threat Intelligence', icon: <ThreatIcon />, path: '/threats' },
  { text: 'Threat Analyzer', icon: <SecurityIcon />, path: '/threat-analyzer' },
  { text: 'Domain Intelligence', icon: <ShieldIcon />, path: '/domain-intelligence' },
  { text: 'File Analyzer', icon: <StorageIcon />, path: '/file-analyzer' },
  { text: 'Analytics', icon: <AnalyticsIcon />, path: '/analytics' },
  { text: 'Admin Panel', icon: <AdminPanelSettingsIcon />, path: '/admin' },
  { text: 'Settings', icon: <SettingsIcon />, path: '/settings' },
];

function App() {
  const theme = useTheme();
  const isMobile = useMediaQuery(theme.breakpoints.down('md'));
  const navigate = useNavigate();
  const location = useLocation();
  
  const [mobileOpen, setMobileOpen] = useState(false);
  const [isAuthenticated, setIsAuthenticated] = useState(false);
  const [currentUser, setCurrentUser] = useState(null);
  const [systemStatus, setSystemStatus] = useState({
    status: 'loading',
    threats: 0,
    packets: 0,
    uptime: 0
  });
  const notifications = [];
  const [snackbar, setSnackbar] = useState({ open: false, message: '', severity: 'info' });

  // Check authentication on app load
  useEffect(() => {
    const token = localStorage.getItem('auth_token');
    const userData = localStorage.getItem('user_data');
    
    if (token && userData) {
      setIsAuthenticated(true);
      setCurrentUser(JSON.parse(userData));
    }
  }, []);

  // Handle drawer toggle for mobile
  const handleDrawerToggle = () => {
    setMobileOpen(!mobileOpen);
  };

  // Handle login
  const handleLogin = (loginResponse) => {
    setIsAuthenticated(true);
    setCurrentUser({
      username: loginResponse.user_id,
      role: loginResponse.role,
      permissions: loginResponse.permissions || []
    });
    
    setSnackbar({
      open: true,
      message: `Welcome back, ${loginResponse.user_id}!`,
      severity: 'success'
    });
  };

  // Handle logout
  const handleLogout = async () => {
    try {
      await apiService.logout();
    } catch (error) {
      console.error('Logout error:', error);
    }
    
    setIsAuthenticated(false);
    setCurrentUser(null);
    localStorage.removeItem('auth_token');
    localStorage.removeItem('user_data');
    
    setSnackbar({
      open: true,
      message: 'Successfully logged out',
      severity: 'info'
    });
  };

  // Fetch system status only when authenticated
  useEffect(() => {
    if (!isAuthenticated) return;

    const fetchStatus = async () => {
      try {
        const status = await apiService.getSystemStatus();
        setSystemStatus(status);
      } catch (error) {
        console.error('Failed to fetch system status:', error);
        setSnackbar({
          open: true,
          message: 'Failed to connect to NetWatcher API',
          severity: 'error'
        });
      }
    };

    fetchStatus();
    const interval = setInterval(fetchStatus, 5000); // Update every 5 seconds
    
    return () => clearInterval(interval);
  }, [isAuthenticated]);

  // If not authenticated, show login form
  if (!isAuthenticated) {
    return <Login onLogin={handleLogin} />;
  }

  // Get current page title
  const getCurrentPageTitle = () => {
    const currentItem = menuItems.find(item => item.path === location.pathname);
    return currentItem ? currentItem.text : 'NetWatcher';
  };

  // Status color based on system health
  const getStatusColor = (status) => {
    switch (status) {
      case 'running': return 'success';
      case 'warning': return 'warning';
      case 'error': return 'error';
      default: return 'default';
    }
  };

  // Drawer content
  const drawer = (
    <Box>
      <Toolbar>
        <Box display="flex" alignItems="center" gap={2}>
          <ShieldIcon color="primary" sx={{ fontSize: 32 }} />
          <Typography variant="h6" component="div" color="primary" fontWeight="bold">
            NetWatcher
          </Typography>
        </Box>
      </Toolbar>
      <Divider />
      
      {/* System Status Card */}
      <Box p={2}>
        <Paper elevation={2} sx={{ p: 2, bgcolor: 'background.default' }}>
          <Typography variant="subtitle2" color="textSecondary" gutterBottom>
            System Status
          </Typography>
          <Box display="flex" alignItems="center" gap={1} mb={1}>
            <Chip 
              label={systemStatus.status} 
              color={getStatusColor(systemStatus.status)}
              size="small"
              icon={<SpeedIcon />}
            />
          </Box>
          <Typography variant="body2" color="textSecondary">
            <StorageIcon sx={{ fontSize: 16, mr: 1, verticalAlign: 'middle' }} />
            {systemStatus.packets.toLocaleString()} packets
          </Typography>
          <Typography variant="body2" color="textSecondary">
            <SecurityIcon sx={{ fontSize: 16, mr: 1, verticalAlign: 'middle' }} />
            {systemStatus.threats} threats detected
          </Typography>
        </Paper>
      </Box>
      
      <Divider />
      
      {/* Navigation Menu */}
      <List>
        {menuItems.map((item) => (
          <ListItem key={item.text} disablePadding>
            <ListItemButton
              selected={location.pathname === item.path}
              onClick={() => {
                navigate(item.path);
                if (isMobile) setMobileOpen(false);
              }}
              sx={{
                mx: 1,
                mb: 0.5,
                borderRadius: 2,
                '&.Mui-selected': {
                  bgcolor: 'primary.main',
                  color: 'white',
                  '&:hover': {
                    bgcolor: 'primary.dark',
                  },
                  '& .MuiListItemIcon-root': {
                    color: 'white',
                  },
                },
              }}
            >
              <ListItemIcon sx={{ minWidth: 40 }}>
                {item.icon}
              </ListItemIcon>
              <ListItemText 
                primary={item.text}
                primaryTypographyProps={{
                  fontSize: '0.9rem',
                  fontWeight: location.pathname === item.path ? 600 : 400
                }}
              />
            </ListItemButton>
          </ListItem>
        ))}
      </List>
    </Box>
  );

  return (
    <Box sx={{ display: 'flex', minHeight: '100vh' }}>
      {/* App Bar */}
      <AppBar
        position="fixed"
        sx={{
          width: { md: `calc(100% - ${drawerWidth}px)` },
          ml: { md: `${drawerWidth}px` },
          zIndex: theme.zIndex.drawer + 1,
        }}
      >
        <Toolbar>
          {isMobile && (
            <IconButton
              color="inherit"
              aria-label="open drawer"
              edge="start"
              onClick={handleDrawerToggle}
              sx={{ mr: 2 }}
            >
              <MenuIcon />
            </IconButton>
          )}
          
          <Typography variant="h6" component="div" sx={{ flexGrow: 1 }}>
            {getCurrentPageTitle()}
          </Typography>
          
          {/* Status indicator */}
          <Chip 
            label={systemStatus.status}
            color={getStatusColor(systemStatus.status)}
            size="small"
            sx={{ mr: 2, color: 'white', 
              '& .MuiChip-label': { color: 'white' }
            }}
          />
          
          {/* Notifications */}
          <IconButton color="inherit">
            <Badge badgeContent={notifications.length} color="error">
              <NotificationsIcon />
            </Badge>
          </IconButton>
          
          {/* User Info & Logout */}
          <Box sx={{ display: 'flex', alignItems: 'center', ml: 1 }}>
            <Typography variant="body2" sx={{ mr: 1, color: 'white' }}>
              {currentUser?.username} ({currentUser?.role})
            </Typography>
            <Button
              color="inherit"
              startIcon={<LogoutIcon />}
              onClick={handleLogout}
              size="small"
            >
              Logout
            </Button>
          </Box>
        </Toolbar>
      </AppBar>

      {/* Navigation Drawer */}
      <Box
        component="nav"
        sx={{ width: { md: drawerWidth }, flexShrink: { md: 0 } }}
      >
        {/* Mobile drawer */}
        {isMobile ? (
          <Drawer
            variant="temporary"
            open={mobileOpen}
            onClose={handleDrawerToggle}
            ModalProps={{
              keepMounted: true, // Better open performance on mobile
            }}
            sx={{
              '& .MuiDrawer-paper': { 
                boxSizing: 'border-box', 
                width: drawerWidth,
                bgcolor: 'background.paper'
              },
            }}
          >
            {drawer}
          </Drawer>
        ) : (
          <Drawer
            variant="permanent"
            sx={{
              '& .MuiDrawer-paper': {
                boxSizing: 'border-box',
                width: drawerWidth,
                bgcolor: 'background.paper',
                borderRight: '1px solid',
                borderColor: 'divider',
              },
            }}
            open
          >
            {drawer}
          </Drawer>
        )}
      </Box>

      {/* Main Content */}
      <Box
        component="main"
        sx={{
          flexGrow: 1,
          width: { md: `calc(100% - ${drawerWidth}px)` },
          minHeight: '100vh',
          bgcolor: 'background.default',
        }}
      >
        <Toolbar /> {/* Spacer for fixed AppBar */}
        
        <Container maxWidth="xl" sx={{ py: 3, px: { xs: 2, sm: 3 } }}>
          <Routes>
            <Route path="/" element={<Dashboard />} />
            <Route path="/network" element={<NetworkMonitor />} />
            <Route path="/threats" element={<ThreatIntel />} />
            <Route path="/threat-analyzer" element={<ThreatAnalyzer />} />
            <Route path="/domain-intelligence" element={<DomainIntelligence />} />
            <Route path="/file-analyzer" element={<FileAnalyzer />} />
            <Route path="/analytics" element={<Analytics />} />
            <Route path="/admin" element={<AdminPanel />} />
            <Route path="/settings" element={<Settings />} />
          </Routes>
        </Container>
      </Box>

      {/* Snackbar for notifications */}
      <Snackbar
        open={snackbar.open}
        autoHideDuration={6000}
        onClose={() => setSnackbar({ ...snackbar, open: false })}
        anchorOrigin={{ vertical: 'bottom', horizontal: 'center' }}
      >
        <Alert 
          onClose={() => setSnackbar({ ...snackbar, open: false })} 
          severity={snackbar.severity}
          sx={{ width: '100%' }}
        >
          {snackbar.message}
        </Alert>
      </Snackbar>
    </Box>
  );
}

export default App;
