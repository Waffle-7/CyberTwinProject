import { useState, useEffect } from 'react';
import { LoginPage } from './components/LoginPage';
import { Dashboard } from './components/Dashboard';
import { VulnerabilityPage } from './components/VulnerabilityPage';
import { DeviceDetailPage } from './components/DeviceDetailPage';
import { DeviceManagementPage } from './components/DeviceManagementPage';
import { PasswordChangePage } from './components/PasswordChangePage';
import { SystemScanPage } from './components/SystemScanPage';
import { UserProfilePage } from './components/UserProfilePage';
import { AdminUsersPage } from './components/AdminUsersPage';
import { SecurityHistoryPage } from './components/SecurityHistoryPage';
import { ThemeProvider } from './components/ThemeProvider';
import { Toaster } from './components/ui/sonner';
import type { DeviceResponse } from './services/deviceService';

type View =
  | 'login'
  | 'dashboard'
  | 'vulnerabilities'
  | 'device-detail'
  | 'device-management'
  | 'password-change'
  | 'system-scan'
  | 'user-profile'
  | 'admin-users'
  | 'security-history';

function initialAuthenticated(): boolean {
  return typeof window !== 'undefined' && Boolean(localStorage.getItem('access_token'));
}

/** When a session restores from localStorage, start on dashboard — not 'login', which renders no route while authenticated (blank / black screen under dark theme). */
function initialViewForSession(): View {
  return initialAuthenticated() ? 'dashboard' : 'login';
}

export default function App() {
  const [isAuthenticated, setIsAuthenticated] = useState(initialAuthenticated);
  const [currentView, setCurrentView] = useState<View>(initialViewForSession);

  useEffect(() => {
    function onSessionExpired() {
      setIsAuthenticated(false);
      setCurrentView('login');
    }
    window.addEventListener('cybertwin:session-expired', onSessionExpired);
    return () => window.removeEventListener('cybertwin:session-expired', onSessionExpired);
  }, []);

  const [deviceDetailSeed, setDeviceDetailSeed] = useState<DeviceResponse | null>(null);
  const [deviceDetailReturnView, setDeviceDetailReturnView] = useState<View>('vulnerabilities');
  const [passwordChangeDevice, setPasswordChangeDevice] = useState<DeviceResponse | null>(null);
  const [passwordChangeBackLabel, setPasswordChangeBackLabel] = useState('Back to Vulnerabilities');
  const [passwordChangeReturnView, setPasswordChangeReturnView] = useState<View>('vulnerabilities');
  const [securityHistoryReturnView, setSecurityHistoryReturnView] = useState<View>('dashboard');

  const handleLogin = () => {
    setIsAuthenticated(true);
    setCurrentView('dashboard');
  };

  const handleLogout = () => {
    localStorage.removeItem('access_token');
    setIsAuthenticated(false);
    setCurrentView('login');
  };

  const navigateTo = (view: View) => {
    setCurrentView(view);
    // Scroll to top for smooth transition
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  return (
    <ThemeProvider>
      {!isAuthenticated ? (
        <>
          <LoginPage onLogin={handleLogin} />
          <Toaster position="bottom-right" />
        </>
      ) : (
        <>
          {currentView === 'dashboard' && (
            <Dashboard
              onLogout={handleLogout}
              onViewVulnerabilities={() => navigateTo('vulnerabilities')}
              onViewSecurityHistory={() => {
                setSecurityHistoryReturnView('dashboard');
                navigateTo('security-history');
              }}
              onViewDeviceManagement={() => navigateTo('device-management')}
              onViewProfile={() => navigateTo('user-profile')}
              onViewAdminUsers={() => navigateTo('admin-users')}
              onViewThreatDevice={(device) => {
                setDeviceDetailSeed(device);
                setDeviceDetailReturnView('dashboard');
                navigateTo('device-detail');
              }}
            />
          )}
          {currentView === 'vulnerabilities' && (
            <VulnerabilityPage
              onBack={() => navigateTo('dashboard')}
              onViewDetail={() => {
                setDeviceDetailSeed(null);
                setDeviceDetailReturnView('vulnerabilities');
                navigateTo('device-detail');
              }}
              onChangePassword={() => {
                setPasswordChangeDevice(null);
                setPasswordChangeBackLabel('Back to Vulnerabilities');
                setPasswordChangeReturnView('vulnerabilities');
                navigateTo('password-change');
              }}
            />
          )}
          {currentView === 'device-detail' && (
            <DeviceDetailPage
              onBack={() => {
                navigateTo(deviceDetailReturnView);
                setDeviceDetailSeed(null);
              }}
              detailSeed={deviceDetailSeed}
              backLabel={
                deviceDetailReturnView === 'dashboard'
                  ? 'Back to Dashboard'
                  : deviceDetailReturnView === 'device-management'
                    ? 'Back to Device Management'
                    : 'Back to Vulnerabilities'
              }
            />
          )}
          {currentView === 'device-management' && (
            <DeviceManagementPage
              onBack={() => navigateTo('dashboard')}
              onViewDetail={(_deviceId, seed) => {
                setDeviceDetailSeed(seed ?? null);
                setDeviceDetailReturnView('device-management');
                navigateTo('device-detail');
              }}
              onViewIncidentHistory={() => {
                setSecurityHistoryReturnView('device-management');
                navigateTo('security-history');
              }}
              onNavigateToPasswordChange={(device) => {
                setPasswordChangeDevice(device);
                setPasswordChangeBackLabel('Back to Device Management');
                setPasswordChangeReturnView('device-management');
                navigateTo('password-change');
              }}
            />
          )}
          {currentView === 'password-change' && (
            <PasswordChangePage
              device={passwordChangeDevice}
              backLabel={passwordChangeBackLabel}
              onBack={() => {
                navigateTo(passwordChangeReturnView);
                setPasswordChangeDevice(null);
              }}
            />
          )}
          {currentView === 'system-scan' && (
            <SystemScanPage 
              onBack={() => navigateTo('dashboard')} 
              onViewVulnerabilities={() => navigateTo('vulnerabilities')}
            />
          )}
          {currentView === 'security-history' && (
            <SecurityHistoryPage
              onBack={() => navigateTo(securityHistoryReturnView)}
              backLabel={
                securityHistoryReturnView === 'device-management'
                  ? 'Back to Device Management'
                  : 'Back to Dashboard'
              }
            />
          )}
          {currentView === 'user-profile' && (
            <UserProfilePage onBack={() => navigateTo('dashboard')} />
          )}
          {currentView === 'admin-users' && (
            <AdminUsersPage onBack={() => navigateTo('dashboard')} />
          )}
          <Toaster position="bottom-right" />
        </>
      )}
    </ThemeProvider>
  );
}
