const { encryptHarcly } = require('./securityUtils'); 
const crypto = require('crypto');

const Sensitivity = {
  HIGH: 'HIGH',         // بيانات تكشف الهوية أو نشاطاً خاصاً جداً (مثل الكاميرا) [cite: 124, 717]
  MEDIUM: 'MEDIUM',     // بيانات أمنية (مثل الأقفال والحركة) [cite: 112, 117]
  LOW: 'LOW'            // بيانات تشغيلية (مثل الحرارة والتلفاز) [cite: 242, 245]
};
const deviceOntology = {
  // --- HIGH Sensitivity (البيانات الحرجة) ---
  'cybertwin/camera/outdoor1/state': Sensitivity.HIGH,
  'cybertwin/camera/outdoor2/state': Sensitivity.HIGH,
  'cybertwin/camera/outdoor3/state': Sensitivity.HIGH,
  'cybertwin/camera/indoor/state': Sensitivity.HIGH, // الأخطر [cite: 105, 127]
  'cybertwin/doorbell/state': Sensitivity.HIGH,      // لأنه يحتوي على فيديو/صوت عادةً [cite: 123]

  // --- MEDIUM Sensitivity (البيانات الأمنية) ---
  'cybertwin/lock/main/state': Sensitivity.MEDIUM,   // أمان فيزيائي [cite: 114, 118]
  'cybertwin/sensor/motion/state': Sensitivity.MEDIUM, // يكشف وجود شخص [cite: 147]
  'cybertwin/sensor/glass/state': Sensitivity.MEDIUM,
  'cybertwin/sensor/smoke/state': Sensitivity.MEDIUM,
  'cybertwin/panel/state': Sensitivity.MEDIUM,

  // --- LOW Sensitivity (البيانات التشغيلية) ---
  'cybertwin/thermostat1/state': Sensitivity.LOW,    // حرارة فقط [cite: 247]
  'cybertwin/thermostat2/state': Sensitivity.LOW,
  'cybertwin/vacuum/state': Sensitivity.LOW,
  'cybertwin/tv/state': Sensitivity.LOW,
  'cybertwin/speaker/state': Sensitivity.LOW,
  'cybertwin/irrigation/state': Sensitivity.LOW
};
function privacyFilter(incomingTopic, rawData) {
    // تحديد المستوى بناءً على القائمة أعلاه
    const level = deviceOntology[incomingTopic] || Sensitivity.LOW;

    let processedData = rawData;
    let protectionMethod = 'NONE';

    if (level === Sensitivity.HIGH) {
        // التشفير الحرفي للبيانات الحرجة
        const encryptionResult = encryptHarcly(rawData); 
        processedData = encryptionResult.encryptedData;
        protectionMethod = 'AES-256-GCM';
    } 
    else if (level === Sensitivity.MEDIUM) {
        // إخفاء الهوية (Hashing) للبيانات الأمنية
        processedData = crypto.createHash('sha256').update(rawData).digest('hex');
        protectionMethod = 'PSEUDONYMIZED';
    }

    return {
        level,
        processedData,
        protectionMethod,
        timestamp: new Date()
    };
}

module.exports = { privacyFilter };