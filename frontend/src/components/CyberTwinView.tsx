import { Canvas, useLoader } from '@react-three/fiber';
// @ts-ignore
import { OBJLoader } from 'three/examples/jsm/loaders/OBJLoader';
// @ts-ignore
import { MTLLoader } from 'three/examples/jsm/loaders/MTLLoader';
import { OrbitControls, Stage, Center } from '@react-three/drei';
import { Suspense } from 'react';

const House = () => {
  const materials = useLoader(MTLLoader, '/models/house.mtl');
  const obj = useLoader(OBJLoader, '/models/house.obj', (loader: any) => {
    materials.preload();
    loader.setMaterials(materials);
  });

  Object.values(materials.materials).forEach((material: any) => {
    material.roughness = 0.4; 
    material.metalness = 0.2; 
  });

  return <primitive object={obj} />;
};

export default function CyberTwinView() {
  return (
    <div style={{ width: '100%', height: '450px', background: '#020617', borderRadius: '12px' }}>
      <Canvas shadows camera={{ position: [20, 20, 20], fov: 40 }}>
        
        <ambientLight intensity={1.5} color="#ffffff" /> 
        <directionalLight position={[10, 20, 10]} intensity={2} color="#ffffff" castShadow />

        <Suspense fallback={null}> 
          {/* السر هنا: adjustCamera يضمن أن الكاميرا ستركز على البيت فوراً */}
          {/* تم تغيير contactShadow إلى shadows لتجنب الخطأ الأحمر في الصورة */}
          <Stage 
            environment="city" 
            intensity={0.5} 
            shadows={{ type: 'contact', opacity: 0.5, blur: 2 }}
            adjustCamera={1.2} // الرقم 1.2 يعني زاوية قريبة ومناسبة للبيت
          >
            <Center>
              <House />
            </Center>
          </Stage>
        </Suspense>

        {/* حدود الزووم تمنع المستخدم من الضياع بعيداً عن البيت */}
        <OrbitControls 
          makeDefault 
          enableDamping 
          minDistance={10} // يمنع الدخول داخل البيت بزيادة
          maxDistance={60} // يمنع الابتعاد كثيراً
          dampingFactor={0.05} 
        />
        
        <color attach="background" args={['#4a5273']} /> 
      </Canvas>
    </div>
  );
}