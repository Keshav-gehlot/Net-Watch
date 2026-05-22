import React, { useState, useCallback } from 'react';
import {
  Box,
  Card,
  CardContent,
  Typography,
  Button,
  LinearProgress,
  Alert,
  Chip,
} from '@mui/material';
import {
  CloudUpload as UploadIcon,
  Description as FileIcon,
  CheckCircle as SuccessIcon,
} from '@mui/icons-material';
import { useDropzone } from 'react-dropzone';
import { apiService } from '../services/api';

const FileAnalyzer = () => {
  const [file, setFile] = useState(null);
  const [uploading, setUploading] = useState(false);
  const [results, setResults] = useState(null);
  const [error, setError] = useState('');

  const onDrop = useCallback((acceptedFiles) => {
    const uploadedFile = acceptedFiles[0];
    if (uploadedFile) {
      setFile(uploadedFile);
      setError('');
    }
  }, []);

  const { getRootProps, getInputProps, isDragActive } = useDropzone({
    onDrop,
    accept: {
      'application/octet-stream': ['.pcap'],
      'text/csv': ['.csv'],
      'application/zip': ['.zip'],
      '*/*': []
    },
    maxFiles: 1,
    maxSize: 50 * 1024 * 1024 // 50MB
  });

  const handleAnalyze = async () => {
    if (!file) return;

    setUploading(true);
    setError('');

    try {
      const formData = new FormData();
      formData.append('file', file);

      const response = await apiService.analyzeFile(formData);
      setResults(response);
    } catch (error) {
      setError(error.message || 'Analysis failed');
    } finally {
      setUploading(false);
    }
  };

  return (
    <Box sx={{ maxWidth: 800, mx: 'auto', p: 3 }}>
      <Typography variant="h4" gutterBottom>
        File Threat Analysis
      </Typography>
      
      {/* Upload Area */}
      <Card sx={{ mb: 3 }}>
        <CardContent>
          <Box
            {...getRootProps()}
            sx={{
              border: 2,
              borderStyle: 'dashed',
              borderColor: isDragActive ? 'primary.main' : 'grey.300',
              borderRadius: 2,
              p: 4,
              textAlign: 'center',
              cursor: 'pointer',
              bgcolor: isDragActive ? 'action.hover' : 'background.paper',
              transition: 'all 0.2s ease-in-out',
              '&:hover': {
                borderColor: 'primary.main',
                bgcolor: 'action.hover',
              }
            }}
          >
            <input {...getInputProps()} />
            <UploadIcon sx={{ fontSize: 48, color: 'text.secondary', mb: 2 }} />
            
            {file ? (
              <Box>
                <Typography variant="h6" gutterBottom>
                  <FileIcon sx={{ mr: 1, verticalAlign: 'middle' }} />
                  {file.name}
                </Typography>
                <Chip 
                  label={`${(file.size / 1024 / 1024).toFixed(2)} MB`} 
                  size="small" 
                  color="primary"
                />
              </Box>
            ) : (
              <Box>
                <Typography variant="h6" gutterBottom>
                  {isDragActive ? 'Drop file here' : 'Click or drag file to upload'}
                </Typography>
                <Typography variant="body2" color="text.secondary">
                  Supports PCAP, CSV, ZIP files (max 50MB)
                </Typography>
              </Box>
            )}
          </Box>

          {file && (
            <Box sx={{ mt: 2, display: 'flex', justifyContent: 'center' }}>
              <Button
                variant="contained"
                startIcon={uploading ? null : <UploadIcon />}
                onClick={handleAnalyze}
                disabled={uploading}
                size="large"
              >
                {uploading ? 'Analyzing...' : 'Analyze File'}
              </Button>
            </Box>
          )}

          {uploading && (
            <Box sx={{ mt: 2 }}>
              <LinearProgress />
              <Typography variant="body2" sx={{ mt: 1, textAlign: 'center' }}>
                Processing file for threats...
              </Typography>
            </Box>
          )}
        </CardContent>
      </Card>

      {error && (
        <Alert severity="error" sx={{ mb: 3 }}>
          {error}
        </Alert>
      )}

      {results && (
        <Card>
          <CardContent>
            <Typography variant="h6" gutterBottom>
              <SuccessIcon sx={{ mr: 1, color: 'success.main', verticalAlign: 'middle' }} />
              Analysis Results
            </Typography>
            
            <Box sx={{ mt: 2 }}>
              <Typography variant="body1">
                <strong>File:</strong> {file.name}
              </Typography>
              <Typography variant="body1">
                <strong>Threat Level:</strong> 
                <Chip 
                  label={results.threat_level || 'Safe'} 
                  color={results.threat_level === 'High' ? 'error' : 'success'}
                  size="small"
                  sx={{ ml: 1 }}
                />
              </Typography>
              <Typography variant="body1">
                <strong>Detections:</strong> {results.detections || 0}
              </Typography>
            </Box>
          </CardContent>
        </Card>
      )}
    </Box>
  );
};

export default FileAnalyzer;