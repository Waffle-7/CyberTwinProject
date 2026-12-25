$devices = @(
  "iot_glass",
  "iot_doorbell",
  "iot_cam_out1",
  "iot_cam_out2",
  "iot_cam_out3",
  "iot_panel",
  "iot_therm2",
  "iot_smoke",
  "iot_vacuum",
  "iot_irrigation",
  "iot_aqara",
  "iot_humidifier",
  "iot_tv",
  "iot_speaker",
  "iot_clock",
  "iot_speaker_air"
)

foreach ($device in $devices) {

  Write-Host "Generating certs for $device..."

  docker run --rm -v ${PWD}:/certs -w /certs alpine/openssl `
    genrsa -out "$device.key" 2048

  docker run --rm -v ${PWD}:/certs -w /certs alpine/openssl `
    req -new `
    -subj "/C=SA/ST=Makkah/O=CyberTwin/OU=IoT/CN=$device" `
    -key "$device.key" `
    -out "$device.csr"

  docker run --rm -v ${PWD}:/certs -w /certs alpine/openssl `
    x509 -req `
    -in "$device.csr" `
    -CA ca.crt `
    -CAkey ca.key `
    -CAcreateserial `
    -out "$device.crt" `
    -days 365 `
    -sha256

  Write-Host "$device done."
}