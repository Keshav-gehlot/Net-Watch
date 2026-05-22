import axios from 'axios';

// Create axios instance with base configuration
const api = axios.create({
  baseURL: process.env.NODE_ENV === 'production' ? '/api' : 'http://localhost:5000/api',
  timeout: 10000,
  headers: {
    'Content-Type': 'application/json',
  },
});

// Request interceptor
api.interceptors.request.use(
  (config) => {
    // Add auth token if available
    const token = localStorage.getItem('auth_token');
    if (token) {
      config.headers.Authorization = token; // Just the token, no Bearer prefix
    }
    return config;
  },
  (error) => {
    return Promise.reject(error);
  }
);

// Response interceptor
api.interceptors.response.use(
  (response) => {
    return response.data;
  },
  (error) => {
    // Handle common errors
    if (error.response?.status === 401) {
      localStorage.removeItem('auth_token');
      // Redirect to login if needed
    }
    
    // Return a user-friendly error message
    const message = error.response?.data?.message || error.message || 'An error occurred';
    throw new Error(message);
  }
);

// API service methods
export const apiService = {
  // System status
  getSystemStatus: async () => {
    try {
      const response = await api.get('/status');
      return {
        status: response.status || 'running',
        threats: response.threat_count || 0,
        packets: response.packet_count || 0,
        uptime: response.uptime || 0,
        database_connected: response.database_connected || false,
        threat_intel_configured: response.threat_intel_configured || false,
      };
    } catch (error) {
      // Return mock data if API is not available
      return {
        status: 'offline',
        threats: 0,
        packets: 0,
        uptime: 0,
        database_connected: false,
        threat_intel_configured: false,
      };
    }
  },

  // Network statistics
  getNetworkStats: async () => {
    try {
      return await api.get('/stats');
    } catch (error) {
      return {
        total_packets: 0,
        total_threats: 0,
        protocols: {},
        top_sources: [],
        top_destinations: [],
      };
    }
  },

  // Get threats
  getThreats: async (params = {}) => {
    try {
      const { limit = 100, timeRange } = typeof params === 'object' ? params : { limit: params };
      let url = `/threats?limit=${limit}`;
      if (timeRange) {
        url += `&timeRange=${timeRange}`;
      }
      const response = await api.get(url);
      return response.threats || [];
    } catch (error) {
      return [];
    }
  },

  // Get packets
  getPackets: async (params = {}) => {
    try {
      const { limit = 100, timeRange } = typeof params === 'object' ? params : { limit: params };
      let url = `/packets?limit=${limit}`;
      if (timeRange) {
        url += `&timeRange=${timeRange}`;
      }
      const response = await api.get(url);
      return response.packets || [];
    } catch (error) {
      return [];
    }
  },

  // Analyze domain
  analyzeDomain: async (domain) => {
    try {
      return await api.post('/analyze-domain', { domain });
    } catch (error) {
      throw error;
    }
  },

  // Start packet capture
  startCapture: async (config = {}) => {
    try {
      return await api.post('/start_capture', config);
    } catch (error) {
      throw error;
    }
  },

  // Stop packet capture
  stopCapture: async () => {
    try {
      return await api.post('/stop_capture');
    } catch (error) {
      throw error;
    }
  },

  // Get capture status
  getCaptureStatus: async () => {
    try {
      return await api.get('/capture_status');
    } catch (error) {
      return { running: false };
    }
  },

  // Get real-time stats (for dashboard)
  getRealTimeStats: async () => {
    try {
      const [status, stats, threats] = await Promise.all([
        apiService.getSystemStatus(),
        apiService.getNetworkStats(),
        apiService.getThreats(10)
      ]);

      return {
        status,
        stats,
        recentThreats: threats,
      };
    } catch (error) {
      return {
        status: { status: 'offline', threats: 0, packets: 0 },
        stats: {},
        recentThreats: [],
      };
    }
  },

  // Get statistics for Analytics component
  getStats: async () => {
    try {
      const response = await api.get('/stats/summary');
      return response;
    } catch (error) {
      // Return mock stats for development
      return {
        totalPackets: Math.floor(Math.random() * 10000) + 5000,
        totalBytes: Math.floor(Math.random() * 100000000) + 50000000,
        avgBandwidth: Math.floor(Math.random() * 1000000) + 500000,
        threatCount: Math.floor(Math.random() * 100) + 50,
        uniqueIPs: Math.floor(Math.random() * 500) + 200,
        protocolCount: Math.floor(Math.random() * 10) + 5,
      };
    }
  },

  // Mock data generators for development
  generateMockData: () => ({
    packets: Array.from({ length: 100 }, (_, i) => ({
      id: i + 1,
      timestamp: new Date(Date.now() - i * 60000).toISOString(),
      src_ip: `192.168.1.${Math.floor(Math.random() * 255)}`,
      dst_ip: `10.0.0.${Math.floor(Math.random() * 255)}`,
      protocol: ['TCP', 'UDP', 'ICMP', 'HTTP', 'HTTPS'][Math.floor(Math.random() * 5)],
      src_port: Math.floor(Math.random() * 65535),
      dst_port: [80, 443, 22, 21, 25, 53, 993, 995][Math.floor(Math.random() * 8)],
      size: Math.floor(Math.random() * 1500) + 64,
    })),
    
    threats: Array.from({ length: 20 }, (_, i) => ({
      id: i + 1,
      timestamp: new Date(Date.now() - i * 300000).toISOString(),
      ip: `172.16.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}`,
      domain: Math.random() > 0.5 ? `malicious${i}.example.com` : null,
      type: ['malware', 'phishing', 'botnet', 'suspicious'][Math.floor(Math.random() * 4)],
      severity: ['low', 'medium', 'high', 'critical'][Math.floor(Math.random() * 4)],
      description: `Threat detected from ${Math.random() > 0.5 ? 'external' : 'internal'} source`,
      blocked: Math.random() > 0.3,
    })),
    
    stats: {
      total_packets: Math.floor(Math.random() * 10000) + 5000,
      total_threats: Math.floor(Math.random() * 100) + 20,
      packets_per_second: Math.floor(Math.random() * 1000) + 100,
      protocols: {
        TCP: Math.floor(Math.random() * 60) + 30,
        UDP: Math.floor(Math.random() * 30) + 10,
        ICMP: Math.floor(Math.random() * 10) + 2,
      },
      top_sources: Array.from({ length: 5 }, (_, i) => ({
        ip: `192.168.1.${i + 10}`,
        count: Math.floor(Math.random() * 1000) + 100,
      })),
    }
  }),

  // Analytics data generator
  getAnalytics: async (timeRange = '24h') => {
    try {
      const response = await api.get(`/analytics?range=${timeRange}`);
      return response.data;
    } catch (error) {
      // Generate mock analytics data
      const hours = Array.from({ length: 24 }, (_, i) => {
        const time = new Date();
        time.setHours(time.getHours() - (23 - i));
        return time.toISOString().substr(11, 5);
      });

      return {
        traffic: hours.map(time => ({
          time,
          packets: Math.floor(Math.random() * 1000) + 100,
          bytes: Math.floor(Math.random() * 1000000) + 10000,
        })),
        protocols: [
          { name: 'TCP', value: 65, count: 650 },
          { name: 'UDP', value: 20, count: 200 },
          { name: 'ICMP', value: 10, count: 100 },
          { name: 'HTTP', value: 3, count: 30 },
          { name: 'HTTPS', value: 2, count: 20 },
        ],
        threats: hours.slice(0, 12).map((time, i) => ({
          time,
          count: Math.floor(Math.random() * 10),
          severity: ['low', 'medium', 'high', 'critical'][Math.floor(Math.random() * 4)],
        })),
        bandwidth: hours.map(time => ({
          time,
          incoming: Math.random() * 100,
          outgoing: Math.random() * 80,
          value: Math.random() * 180,
        })),
        topIPs: [
          { ip: '192.168.1.100', packets: 1500, bytes: 2048000 },
          { ip: '10.0.0.50', packets: 1200, bytes: 1536000 },
          { ip: '172.16.0.25', packets: 800, bytes: 1024000 },
          { ip: '192.168.1.200', packets: 600, bytes: 768000 },
          { ip: '10.0.0.75', packets: 400, bytes: 512000 },
        ],
        topPorts: [
          { port: 80, protocol: 'HTTP', connections: 450 },
          { port: 443, protocol: 'HTTPS', connections: 380 },
          { port: 22, protocol: 'SSH', connections: 120 },
          { port: 53, protocol: 'DNS', connections: 200 },
          { port: 25, protocol: 'SMTP', connections: 80 },
        ],
      };
    }
  },

  // Admin system access methods
  getSystemServices: async () => {
    try {
      const response = await api.get('/admin/services');
      return response.services || [];
    } catch (error) {
      // Return mock services for development
      return [
        { name: 'netwatcher-backend', description: 'NetWatcher API Service', status: 'running' },
        { name: 'packet-capture', description: 'Packet Capture Service', status: 'running' },
        { name: 'threat-detection', description: 'Threat Detection Engine', status: 'running' },
        { name: 'database', description: 'SQLite Database Service', status: 'running' },
        { name: 'firewall', description: 'Network Firewall', status: 'stopped' },
      ];
    }
  },

  getNetworkInterfaces: async () => {
    try {
      const response = await api.get('/admin/network/interfaces');
      return response.interfaces || [];
    } catch (error) {
      // Return mock network interfaces
      return [
        { name: 'eth0', ip: '192.168.1.100', mac: '00:1B:44:11:3A:B7', status: 'up', speed: '1 Gbps' },
        { name: 'wlan0', ip: '192.168.1.50', mac: '00:1B:44:11:3A:B8', status: 'up', speed: '300 Mbps' },
        { name: 'lo', ip: '127.0.0.1', mac: '00:00:00:00:00:00', status: 'up', speed: 'N/A' },
      ];
    }
  },

  getSystemInfo: async () => {
    try {
      const response = await api.get('/admin/system/info');
      return response;
    } catch (error) {
      // Return mock system info
      return {
        os: 'Windows 10 Pro',
        architecture: 'x64',
        hostname: 'NETWATCHER-PC',
        uptime: '2 days, 5 hours',
        cpu_usage: Math.floor(Math.random() * 30) + 20,
        memory_usage: Math.floor(Math.random() * 40) + 30,
        disk_usage: Math.floor(Math.random() * 20) + 60,
        network_load: '25.6 Mbps',
      };
    }
  },

  getFirewallRules: async () => {
    try {
      const response = await api.get('/admin/firewall/rules');
      return response.rules || [];
    } catch (error) {
      // Return mock firewall rules
      return [
        { id: 1, ip: '192.168.1.0/24', port: '*', action: 'allow', description: 'Local network access' },
        { id: 2, ip: '10.0.0.0/8', port: '22', action: 'block', description: 'Block SSH from private networks' },
        { id: 3, ip: '0.0.0.0/0', port: '80,443', action: 'allow', description: 'Web traffic' },
      ];
    }
  },

  startService: async (serviceName) => {
    try {
      return await api.post(`/admin/services/${serviceName}/start`);
    } catch (error) {
      throw error;
    }
  },

  stopService: async (serviceName) => {
    try {
      return await api.post(`/admin/services/${serviceName}/stop`);
    } catch (error) {
      throw error;
    }
  },

  addFirewallRule: async (rule) => {
    try {
      return await api.post('/admin/firewall/rules', rule);
    } catch (error) {
      throw error;
    }
  },

  deleteFirewallRule: async (ruleId) => {
    try {
      return await api.delete(`/admin/firewall/rules/${ruleId}`);
    } catch (error) {
      throw error;
    }
  },

  // Threat Analyzer methods
  analyzeIP: async (ip) => {
    try {
      return await api.post('/analyze-ip', { ip });
    } catch (error) {
      throw error;
    }
  },

  analyzeFileHash: async (hash) => {
    try {
      return await api.post('/analyze-file', { hash });
    } catch (error) {
      throw error;
    }
  },

  analyzeURL: async (url) => {
    try {
      return await api.post('/analyze-url', { url });
    } catch (error) {
      throw error;
    }
  },

  analyzeFile: async (formData) => {
    try {
      return await api.post('/upload-file', formData, {
        headers: {
          'Content-Type': 'multipart/form-data',
        },
      });
    } catch (error) {
      throw error;
    }
  },

  // Authentication methods
  login: async (credentials) => {
    try {
      const response = await api.post('/auth/login', credentials);
      if (response.session_id) {
        localStorage.setItem('auth_token', response.session_id);
        localStorage.setItem('user_info', JSON.stringify({
          user_id: response.user_id,
          role: response.role,
          permissions: response.permissions
        }));
      }
      return response;
    } catch (error) {
      throw error;
    }
  },

  logout: async () => {
    try {
      await api.post('/auth/logout');
    } catch (error) {
      // Continue with logout even if API call fails
    } finally {
      localStorage.removeItem('auth_token');
      localStorage.removeItem('user_info');
    }
  },

  getCurrentUser: async () => {
    try {
      return await api.get('/auth/me');
    } catch (error) {
      throw error;
    }
  },

  // Check if user is authenticated
  isAuthenticated: () => {
    return !!localStorage.getItem('auth_token');
  },

  // Get user info from localStorage
  getUserInfo: () => {
    const userInfo = localStorage.getItem('user_info');
    return userInfo ? JSON.parse(userInfo) : null;
  }
};

export default api;
