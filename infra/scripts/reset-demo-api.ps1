# Reset CyberTwin demo: clears alerts + isolation via FastAPI (admin/analyst JWT).
# Usage: .\reset-demo-api.ps1
# Default backend: http://localhost:8000

param([string]$BaseUrl = 'http://localhost:8000')

$loginBody = '{"email":"admin@local.dev","password":"admin123"}'
try {
  $tok = (Invoke-RestMethod -Method Post -Uri "$BaseUrl/auth/login" -Body $loginBody -ContentType 'application/json').access_token
  $headers = @{ Authorization = "Bearer $tok" }
  $r = Invoke-RestMethod -Method Post -Uri "$BaseUrl/demo/reset-security-state" -Headers $headers
  Write-Host ($r | ConvertTo-Json -Compress)
} catch {
  Write-Host "Reset failed: $_" -ForegroundColor Red
  exit 1
}
