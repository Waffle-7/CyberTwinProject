import { useState, useEffect } from 'react';
import { toast } from 'sonner';
import { deviceService } from '@/services';
import { canonicalDeviceId, isWhitelistedDeviceId } from '@/lib/deviceRegistry';
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from './ui/card';
import { Button } from './ui/button';
import { Badge } from './ui/badge';
import { Progress } from './ui/progress';
import { Separator } from './ui/separator';
import {
  ArrowLeft,
  Shield,
  Camera,
  Lock,
  Wifi,
  AlertTriangle,
  CheckCircle2,
  XCircle,
  Clock,
  Zap,
  RefreshCw,
  Activity,
  Network,
  Key,
  HardDrive,
  Scan,
} from 'lucide-react';

interface SystemScanPageProps {
  onBack: () => void;
  onViewVulnerabilities: () => void;
}

interface ScanItem {
  id: string;
  name: string;
  status: 'pending' | 'scanning' | 'passed' | 'warning' | 'failed';
  icon: React.ReactNode;
  details?: string;
}

export function SystemScanPage({ onBack, onViewVulnerabilities }: SystemScanPageProps) {
  const [outdatedFirmwareCount, setOutdatedFirmwareCount] = useState<number | null>(null);
  const [fwBulkBusy, setFwBulkBusy] = useState(false);

  const [isScanning, setIsScanning] = useState(false);
  const [scanProgress, setScanProgress] = useState(0);
  const [scanComplete, setScanComplete] = useState(false);
  const [currentScanStep, setCurrentScanStep] = useState('');
  const [scanStartTime, setScanStartTime] = useState<Date | null>(null);
  const [scanDuration, setScanDuration] = useState(0);

  const [scanItems, setScanItems] = useState<ScanItem[]>([
    { id: '1', name: 'Network Security', status: 'pending', icon: <Wifi className="w-5 h-5" /> },
    { id: '2', name: 'Security Cameras', status: 'pending', icon: <Camera className="w-5 h-5" /> },
    { id: '3', name: 'Smart Locks', status: 'pending', icon: <Lock className="w-5 h-5" /> },
    { id: '4', name: 'Device Authentication', status: 'pending', icon: <Key className="w-5 h-5" /> },
    { id: '5', name: 'Firmware Updates', status: 'pending', icon: <HardDrive className="w-5 h-5" /> },
    { id: '6', name: 'Motion Sensors', status: 'pending', icon: <Activity className="w-5 h-5" /> },
    { id: '7', name: 'Encryption Status', status: 'pending', icon: <Shield className="w-5 h-5" /> },
    { id: '8', name: 'Port Security', status: 'pending', icon: <Network className="w-5 h-5" /> },
  ]);

  useEffect(() => {
    if (!scanComplete) return;
    let cancelled = false;
    void (async () => {
      try {
        const res = await deviceService.getAll();
        const rows = res.data.filter((d) =>
          isWhitelistedDeviceId(canonicalDeviceId(d.name)),
        );
        const n = rows.filter((d) => d.is_outdated === true).length;
        if (!cancelled) setOutdatedFirmwareCount(n);
      } catch {
        if (!cancelled) setOutdatedFirmwareCount(0);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [scanComplete]);

  const handleBulkFirmwareFromScan = async () => {
    setFwBulkBusy(true);
    try {
      const res = await deviceService.getAll();
      const rows = res.data.filter((d) =>
        isWhitelistedDeviceId(canonicalDeviceId(d.name)),
      );
      const ids = rows.filter((d) => d.is_outdated === true).map((d) => d.id);
      if (ids.length === 0) {
        setOutdatedFirmwareCount(0);
        return;
      }
      const results = await Promise.allSettled(ids.map((id) => deviceService.updateFirmware(id)));
      const ok = results.filter((r) => r.status === 'fulfilled').length;
      const failed = ids.length - ok;
      const res2 = await deviceService.getAll();
      const rows2 = res2.data.filter((d) =>
        isWhitelistedDeviceId(canonicalDeviceId(d.name)),
      );
      const remaining = rows2.filter((d) => d.is_outdated === true).length;
      setOutdatedFirmwareCount(remaining);
      if (ok > 0) {
        toast.success('Firmware updates applied', {
          description: `${ok} device${ok === 1 ? '' : 's'} updated.`,
        });
      }
      if (failed > 0) {
        toast.error(`${failed} device${failed === 1 ? '' : 's'} failed to update.`);
      }
    } catch (err) {
      console.error(err);
      toast.error('Could not update firmware.');
    } finally {
      setFwBulkBusy(false);
    }
  };

  const startScan = () => {
    setOutdatedFirmwareCount(null);
    setIsScanning(true);
    setScanComplete(false);
    setScanProgress(0);
    setScanStartTime(new Date());
    setScanDuration(0);
    
    // Reset all items to pending
    setScanItems(items => items.map(item => ({ ...item, status: 'pending' })));

    // Simulate scanning process
    const scanSteps = [
      { step: 'Initializing security scan...', itemId: null, delay: 500 },
      { step: 'Scanning network security...', itemId: '1', delay: 1200, result: 'passed' },
      { step: 'Checking security cameras...', itemId: '2', delay: 1500, result: 'passed' },
      { step: 'Testing smart locks...', itemId: '3', delay: 1300, result: 'failed', details: 'Critical firmware update required' },
      { step: 'Verifying device authentication...', itemId: '4', delay: 1100, result: 'warning', details: 'Weak password detected on 1 device' },
      { step: 'Checking firmware updates...', itemId: '5', delay: 1400, result: 'warning', details: '2 devices need updates' },
      { step: 'Monitoring motion sensors...', itemId: '6', delay: 1000, result: 'passed' },
      { step: 'Validating encryption...', itemId: '7', delay: 1200, result: 'passed' },
      { step: 'Analyzing port security...', itemId: '8', delay: 1100, result: 'passed' },
      { step: 'Finalizing scan results...', itemId: null, delay: 800 },
    ];

    let currentProgress = 0;
    let currentTime = 0;

    scanSteps.forEach((step, index) => {
      setTimeout(() => {
        setCurrentScanStep(step.step);
        
        if (step.itemId) {
          // Mark current item as scanning
          setScanItems(items => items.map(item => 
            item.id === step.itemId 
              ? { ...item, status: 'scanning' as const }
              : item
          ));

          // After a brief moment, mark as completed with result
          setTimeout(() => {
            setScanItems(items => items.map(item => 
              item.id === step.itemId 
                ? { 
                    ...item, 
                    status: step.result as 'passed' | 'warning' | 'failed',
                    details: step.details 
                  }
                : item
            ));
          }, step.delay * 0.6);
        }

        currentProgress = ((index + 1) / scanSteps.length) * 100;
        setScanProgress(currentProgress);

        currentTime += step.delay;
        setScanDuration(Math.floor(currentTime / 1000));

        // Complete scan
        if (index === scanSteps.length - 1) {
          setTimeout(() => {
            setIsScanning(false);
            setScanComplete(true);
            setCurrentScanStep('Scan complete');
          }, step.delay);
        }
      }, scanSteps.slice(0, index).reduce((sum, s) => sum + s.delay, 0));
    });
  };

  const getStatusIcon = (status: ScanItem['status']) => {
    switch (status) {
      case 'passed':
        return <CheckCircle2 className="w-5 h-5 text-green-600" />;
      case 'warning':
        return <AlertTriangle className="w-5 h-5 text-amber-600" />;
      case 'failed':
        return <XCircle className="w-5 h-5 text-red-600" />;
      case 'scanning':
        return <RefreshCw className="w-5 h-5 text-blue-600 animate-spin" />;
      default:
        return <div className="w-5 h-5 rounded-full border-2 border-slate-300" />;
    }
  };

  const getStatusBadge = (status: ScanItem['status']) => {
    switch (status) {
      case 'passed':
        return <Badge className="bg-green-500 text-xs">Passed</Badge>;
      case 'warning':
        return <Badge className="bg-amber-500 text-xs">Warning</Badge>;
      case 'failed':
        return <Badge className="bg-red-500 text-xs">Failed</Badge>;
      case 'scanning':
        return <Badge className="bg-blue-500 text-xs">Scanning...</Badge>;
      default:
        return <Badge variant="outline" className="text-xs">Pending</Badge>;
    }
  };

  const passedCount = scanItems.filter(item => item.status === 'passed').length;
  const warningCount = scanItems.filter(item => item.status === 'warning').length;
  const failedCount = scanItems.filter(item => item.status === 'failed').length;
  const totalIssues = warningCount + failedCount;

  const securityScore = scanComplete 
    ? Math.round((passedCount / scanItems.length) * 100) 
    : 0;

  return (
    <div className="min-h-screen bg-gradient-to-br from-slate-50 via-blue-50 to-indigo-50 dark:from-slate-900 dark:via-slate-800 dark:to-slate-900 p-6 transition-colors duration-300">
      <div className="max-w-6xl mx-auto">
        <Button
          variant="ghost"
          onClick={onBack}
          className="mb-6 text-blue-600 dark:text-blue-400 hover:text-blue-700 dark:hover:text-blue-300 hover:bg-blue-50 dark:hover:bg-blue-950"
        >
          <ArrowLeft className="w-4 h-4 mr-2" />
          Back to Dashboard
        </Button>

        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          {/* Main Scan Area - Left */}
          <div className="lg:col-span-2 space-y-6">
            {/* Scan Control Card */}
            <Card className="border-0 shadow-lg bg-white dark:bg-slate-800 dark:border dark:border-slate-700">
              <CardHeader>
                <div className="flex items-center justify-between">
                  <div>
                    <CardTitle className="text-2xl text-slate-800 dark:text-white flex items-center gap-2">
                      <Scan className="w-7 h-7 text-blue-600 dark:text-blue-400" />
                      Full System Security Scan
                    </CardTitle>
                    <CardDescription className="mt-2 dark:text-slate-400">
                      Comprehensive security audit of all connected devices
                    </CardDescription>
                  </div>
                  {scanComplete && (
                    <Badge 
                      className={`${
                        securityScore >= 80 ? 'bg-green-500' : 
                        securityScore >= 60 ? 'bg-amber-500' : 'bg-red-500'
                      } px-4 py-2 text-base`}
                    >
                      {securityScore}/100
                    </Badge>
                  )}
                </div>
              </CardHeader>
              <CardContent>
                {!isScanning && !scanComplete && (
                  <div className="text-center py-12">
                    <div className="w-20 h-20 bg-gradient-to-br from-blue-100 to-indigo-100 dark:from-blue-950 dark:to-indigo-950 rounded-full flex items-center justify-center mx-auto mb-6">
                      <Scan className="w-10 h-10 text-blue-600 dark:text-blue-400" />
                    </div>
                    <h3 className="text-xl text-slate-800 dark:text-white mb-3">Ready to Scan</h3>
                    <p className="text-slate-600 dark:text-slate-400 mb-6 max-w-md mx-auto">
                      Run a comprehensive security check on all devices, network connections, 
                      firmware updates, and authentication systems.
                    </p>
                    <Button
                      onClick={startScan}
                      className="bg-gradient-to-r from-blue-500 to-indigo-600 hover:from-blue-600 hover:to-indigo-700 h-12 px-8"
                    >
                      <Scan className="w-5 h-5 mr-2" />
                      Start Security Scan
                    </Button>
                  </div>
                )}

                {(isScanning || scanComplete) && (
                  <div>
                    {/* Scanning Animation */}
                    {isScanning && (
                      <div className="mb-6">
                        <div className="relative w-32 h-32 mx-auto mb-6">
                          {/* Animated radar effect */}
                          <div className="absolute inset-0 flex items-center justify-center">
                            <div className="w-32 h-32 border-4 border-blue-200 dark:border-blue-900 rounded-full animate-pulse"></div>
                            <div className="absolute w-24 h-24 border-4 border-blue-300 dark:border-blue-800 rounded-full animate-ping"></div>
                            <div className="absolute w-16 h-16 bg-gradient-to-br from-blue-500 to-indigo-600 rounded-full flex items-center justify-center">
                              <Scan className="w-8 h-8 text-white animate-pulse" />
                            </div>
                          </div>
                        </div>
                        <div className="text-center mb-4">
                          <p className="text-lg text-slate-800 dark:text-white mb-2">{currentScanStep}</p>
                          <p className="text-sm text-slate-500 dark:text-slate-400">
                            {scanProgress.toFixed(0)}% Complete • {scanDuration}s elapsed
                          </p>
                        </div>
                        <Progress value={scanProgress} className="h-3" />
                      </div>
                    )}

                    {/* Scan Complete */}
                    {scanComplete && (
                      <div className="mb-6 text-center">
                        <div className={`w-20 h-20 mx-auto mb-4 rounded-full flex items-center justify-center ${
                          securityScore >= 80 ? 'bg-gradient-to-br from-green-100 to-emerald-100 dark:from-green-950 dark:to-emerald-950' :
                          securityScore >= 60 ? 'bg-gradient-to-br from-amber-100 to-orange-100 dark:from-amber-950 dark:to-orange-950' :
                          'bg-gradient-to-br from-red-100 to-rose-100 dark:from-red-950 dark:to-rose-950'
                        }`}>
                          <Shield className={`w-10 h-10 ${
                            securityScore >= 80 ? 'text-green-600 dark:text-green-400' :
                            securityScore >= 60 ? 'text-amber-600 dark:text-amber-400' : 'text-red-600 dark:text-red-400'
                          }`} />
                        </div>
                        <h3 className="text-xl text-slate-800 dark:text-white mb-2">Scan Complete</h3>
                        <p className="text-slate-600 dark:text-slate-400 mb-4">
                          {totalIssues === 0 
                            ? 'All security checks passed! Your system is secure.'
                            : `Found ${totalIssues} issue${totalIssues > 1 ? 's' : ''} requiring attention.`
                          }
                        </p>
                        {outdatedFirmwareCount != null && outdatedFirmwareCount > 0 && (
                          <div className="mb-4 flex flex-wrap items-center justify-center gap-3 rounded-xl border border-amber-200 bg-amber-50 px-4 py-3 text-sm dark:border-amber-800 dark:bg-amber-950/40">
                            <AlertTriangle className="h-5 w-5 shrink-0 text-amber-600 dark:text-amber-400" />
                            <span className="text-slate-800 dark:text-slate-100">
                              {outdatedFirmwareCount}{' '}
                              {outdatedFirmwareCount === 1 ? 'device requires' : 'devices require'} critical
                              updates
                            </span>
                            <Button
                              type="button"
                              size="sm"
                              disabled={fwBulkBusy}
                              onClick={() => void handleBulkFirmwareFromScan()}
                              className="bg-gradient-to-r from-amber-600 to-orange-600 hover:from-amber-700 hover:to-orange-700"
                            >
                              {fwBulkBusy ? (
                                <>
                                  <RefreshCw className="mr-2 h-4 w-4 animate-spin" />
                                  Updating…
                                </>
                              ) : (
                                <>
                                  <HardDrive className="mr-2 h-4 w-4" />
                                  Update all
                                </>
                              )}
                            </Button>
                          </div>
                        )}
                        <div className="flex justify-center gap-3">
                          <Button
                            onClick={startScan}
                            variant="outline"
                            className="border-slate-300 dark:border-slate-600 dark:hover:bg-slate-700"
                          >
                            <RefreshCw className="w-4 h-4 mr-2" />
                            Rescan
                          </Button>
                          {totalIssues > 0 && (
                            <Button
                              onClick={onViewVulnerabilities}
                              className="bg-gradient-to-r from-blue-500 to-indigo-600 hover:from-blue-600 hover:to-indigo-700"
                            >
                              <AlertTriangle className="w-4 h-4 mr-2" />
                              Fix Issues
                            </Button>
                          )}
                        </div>
                      </div>
                    )}

                    {/* Scan Items List */}
                    <div className="space-y-3">
                      {scanItems.map(item => (
                        <div
                          key={item.id}
                          className={`p-4 rounded-xl border transition-all ${
                            item.status === 'scanning' 
                              ? 'bg-blue-50 dark:bg-blue-950/30 border-blue-200 dark:border-blue-900 shadow-md' 
                              : item.status === 'passed'
                              ? 'bg-green-50 dark:bg-green-950/30 border-green-200 dark:border-green-900'
                              : item.status === 'warning'
                              ? 'bg-amber-50 dark:bg-amber-950/30 border-amber-200 dark:border-amber-900'
                              : item.status === 'failed'
                              ? 'bg-red-50 dark:bg-red-950/30 border-red-200 dark:border-red-900'
                              : 'bg-slate-50 dark:bg-slate-900/50 border-slate-200 dark:border-slate-700'
                          }`}
                        >
                          <div className="flex items-center justify-between">
                            <div className="flex items-center gap-3">
                              <div className={`w-10 h-10 rounded-lg flex items-center justify-center ${
                                item.status === 'scanning' ? 'bg-blue-100 dark:bg-blue-900' :
                                item.status === 'passed' ? 'bg-green-100 dark:bg-green-900' :
                                item.status === 'warning' ? 'bg-amber-100 dark:bg-amber-900' :
                                item.status === 'failed' ? 'bg-red-100 dark:bg-red-900' :
                                'bg-slate-100 dark:bg-slate-800'
                              }`}>
                                <div className={
                                  item.status === 'scanning' ? 'text-blue-600 dark:text-blue-400' :
                                  item.status === 'passed' ? 'text-green-600 dark:text-green-400' :
                                  item.status === 'warning' ? 'text-amber-600 dark:text-amber-400' :
                                  item.status === 'failed' ? 'text-red-600 dark:text-red-400' :
                                  'text-slate-400 dark:text-slate-500'
                                }>
                                  {item.icon}
                                </div>
                              </div>
                              <div>
                                <div className="text-sm text-slate-800 dark:text-white">{item.name}</div>
                                {item.details && (
                                  <p className="text-xs text-slate-600 dark:text-slate-400 mt-1">{item.details}</p>
                                )}
                              </div>
                            </div>
                            <div className="flex items-center gap-3">
                              {getStatusIcon(item.status)}
                              {getStatusBadge(item.status)}
                            </div>
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </CardContent>
            </Card>
          </div>

          {/* Stats & Info - Right */}
          <div className="space-y-6">
            {/* Scan Summary */}
            {scanComplete && (
              <Card className="border-0 shadow-lg bg-white dark:bg-slate-800 dark:border dark:border-slate-700">
                <CardHeader>
                  <CardTitle className="text-slate-800 dark:text-white">Scan Summary</CardTitle>
                </CardHeader>
                <CardContent className="space-y-4">
                  <div className="flex justify-between items-center">
                    <span className="text-sm text-slate-600 dark:text-slate-400">Items Checked:</span>
                    <span className="text-slate-800 dark:text-white">{scanItems.length}</span>
                  </div>
                  <Separator className="dark:bg-slate-700" />
                  <div className="flex justify-between items-center">
                    <div className="flex items-center gap-2">
                      <CheckCircle2 className="w-4 h-4 text-green-600 dark:text-green-400" />
                      <span className="text-sm text-slate-600 dark:text-slate-400">Passed:</span>
                    </div>
                    <span className="text-slate-800 dark:text-white">{passedCount}</span>
                  </div>
                  <Separator className="dark:bg-slate-700" />
                  <div className="flex justify-between items-center">
                    <div className="flex items-center gap-2">
                      <AlertTriangle className="w-4 h-4 text-amber-600 dark:text-amber-400" />
                      <span className="text-sm text-slate-600 dark:text-slate-400">Warnings:</span>
                    </div>
                    <span className="text-slate-800 dark:text-white">{warningCount}</span>
                  </div>
                  <Separator className="dark:bg-slate-700" />
                  <div className="flex justify-between items-center">
                    <div className="flex items-center gap-2">
                      <XCircle className="w-4 h-4 text-red-600 dark:text-red-400" />
                      <span className="text-sm text-slate-600 dark:text-slate-400">Failed:</span>
                    </div>
                    <span className="text-slate-800 dark:text-white">{failedCount}</span>
                  </div>
                  <Separator className="dark:bg-slate-700" />
                  <div className="flex justify-between items-center">
                    <div className="flex items-center gap-2">
                      <Clock className="w-4 h-4 text-slate-600 dark:text-slate-400" />
                      <span className="text-sm text-slate-600 dark:text-slate-400">Duration:</span>
                    </div>
                    <span className="text-slate-800 dark:text-white">{scanDuration}s</span>
                  </div>
                </CardContent>
              </Card>
            )}

            {/* Scan Info */}
            <Card className="border-0 shadow-lg bg-gradient-to-br from-blue-50 to-indigo-50 dark:from-blue-950/30 dark:to-indigo-950/30 dark:border dark:border-slate-700">
              <CardHeader>
                <CardTitle className="text-slate-800 dark:text-white flex items-center gap-2">
                  <Shield className="w-5 h-5 text-blue-600 dark:text-blue-400" />
                  What Gets Scanned?
                </CardTitle>
              </CardHeader>
              <CardContent className="space-y-3 text-sm text-slate-700 dark:text-slate-300">
                <div className="flex items-start gap-2">
                  <CheckCircle2 className="w-4 h-4 text-blue-600 dark:text-blue-400 mt-0.5 flex-shrink-0" />
                  <span>Network security and firewall settings</span>
                </div>
                <div className="flex items-start gap-2">
                  <CheckCircle2 className="w-4 h-4 text-blue-600 dark:text-blue-400 mt-0.5 flex-shrink-0" />
                  <span>All connected security devices</span>
                </div>
                <div className="flex items-start gap-2">
                  <CheckCircle2 className="w-4 h-4 text-blue-600 dark:text-blue-400 mt-0.5 flex-shrink-0" />
                  <span>Firmware versions and updates</span>
                </div>
                <div className="flex items-start gap-2">
                  <CheckCircle2 className="w-4 h-4 text-blue-600 dark:text-blue-400 mt-0.5 flex-shrink-0" />
                  <span>Password strength and authentication</span>
                </div>
                <div className="flex items-start gap-2">
                  <CheckCircle2 className="w-4 h-4 text-blue-600 dark:text-blue-400 mt-0.5 flex-shrink-0" />
                  <span>Encryption and data protection</span>
                </div>
                <div className="flex items-start gap-2">
                  <CheckCircle2 className="w-4 h-4 text-blue-600 dark:text-blue-400 mt-0.5 flex-shrink-0" />
                  <span>Port security and open connections</span>
                </div>
              </CardContent>
            </Card>

            {/* Scan History */}
            <Card className="border-0 shadow-lg bg-white dark:bg-slate-800 dark:border dark:border-slate-700">
              <CardHeader>
                <CardTitle className="text-slate-800 dark:text-white">Scan History</CardTitle>
              </CardHeader>
              <CardContent className="space-y-3">
                <div className="p-3 bg-slate-50 dark:bg-slate-900/50 rounded-lg">
                  <div className="flex justify-between items-center mb-1">
                    <span className="text-sm text-slate-700 dark:text-slate-300">Last Scan</span>
                    <Badge variant="outline" className="bg-green-50 dark:bg-green-950 text-green-700 dark:text-green-400 border-green-200 dark:border-green-900 text-xs">
                      91/100
                    </Badge>
                  </div>
                  <p className="text-xs text-slate-500 dark:text-slate-400">Nov 3, 2025 • 2:30 PM</p>
                </div>
                <div className="p-3 bg-slate-50 dark:bg-slate-900/50 rounded-lg">
                  <div className="flex justify-between items-center mb-1">
                    <span className="text-sm text-slate-700 dark:text-slate-300">Previous Scan</span>
                    <Badge variant="outline" className="bg-amber-50 dark:bg-amber-950 text-amber-700 dark:text-amber-400 border-amber-200 dark:border-amber-900 text-xs">
                      78/100
                    </Badge>
                  </div>
                  <p className="text-xs text-slate-500 dark:text-slate-400">Oct 28, 2025 • 9:15 AM</p>
                </div>
                <div className="p-3 bg-slate-50 dark:bg-slate-900/50 rounded-lg">
                  <div className="flex justify-between items-center mb-1">
                    <span className="text-sm text-slate-700 dark:text-slate-300">Oct 15 Scan</span>
                    <Badge variant="outline" className="bg-green-50 dark:bg-green-950 text-green-700 dark:text-green-400 border-green-200 dark:border-green-900 text-xs">
                      89/100
                    </Badge>
                  </div>
                  <p className="text-xs text-slate-500 dark:text-slate-400">Oct 15, 2025 • 11:00 AM</p>
                </div>
              </CardContent>
            </Card>

            {/* Quick Actions */}
            <Card className="border-0 shadow-lg bg-white dark:bg-slate-800 dark:border dark:border-slate-700">
              <CardHeader>
                <CardTitle className="text-slate-800 dark:text-white">Quick Actions</CardTitle>
              </CardHeader>
              <CardContent className="space-y-2">
                <Button
                  variant="outline"
                  className="w-full justify-start border-slate-300 dark:border-slate-600 hover:bg-slate-50 dark:hover:bg-slate-700"
                  onClick={onViewVulnerabilities}
                >
                  <AlertTriangle className="w-4 h-4 mr-2" />
                  View All Vulnerabilities
                </Button>
                <Button
                  variant="outline"
                  className="w-full justify-start border-slate-300 dark:border-slate-600 hover:bg-slate-50 dark:hover:bg-slate-700"
                >
                  <Zap className="w-4 h-4 mr-2" />
                  Schedule Auto Scans
                </Button>
                <Button
                  variant="outline"
                  className="w-full justify-start border-slate-300 dark:border-slate-600 hover:bg-slate-50 dark:hover:bg-slate-700"
                >
                  <Clock className="w-4 h-4 mr-2" />
                  View Full Scan Report
                </Button>
              </CardContent>
            </Card>
          </div>
        </div>
      </div>
    </div>
  );
}