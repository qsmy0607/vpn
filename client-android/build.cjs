const {execFileSync:exec}=require('node:child_process'),fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto');
const src=__dirname,dir=path.resolve(src,'../publish/android'),out=path.resolve(src,'../packages/admin-web/public/downloads/Lantu-Android.apk');
fs.mkdirSync(dir,{recursive:true});process.chdir(dir);
function run(cmd,...args){exec(cmd,args,{stdio:'inherit'})}
function dep(file,url,hash){
 if(!fs.existsSync(file))run('curl.exe','-fsSL',url,'-o',file);
 if(crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex')!==hash.toLowerCase())throw Error(file);
}
const repo='https://dl.google.com/android/repository/';
dep('platform.zip',repo+'platform-35_r02.zip','0988CACAD01B38A18A47BAC14A0695F246BC76C1B06C0EEB8EB0DC825AB0C8E0');
dep('tools.zip',repo+'build-tools_r35_windows.zip','5753C679A1B90BCF6FBC9945A2CE39DFB9E74F1DF0831A1E1866AE5B594326F0');
dep('tunnel.aar','https://repo.maven.apache.org/maven2/com/wireguard/android/tunnel/1.0.20260102/tunnel-1.0.20260102.aar','2B9C16DB026496123E4DB695D26D03D1958A201096C7C4C89B21077DC70F3119');
dep('collection.jar','https://dl.google.com/dl/android/maven2/androidx/collection/collection/1.2.0/collection-1.2.0.jar','16D77E8C443FA55FE9A6074D00445D520CA5C9F913CEFDBF4828356255214E42');
if(!fs.existsSync('android-15/aapt2.exe'))run('tar.exe','-xf','tools.zip');
if(!fs.existsSync('android-35/android.jar'))run('tar.exe','-xf','platform.zip');
run('jar','xf','tunnel.aar');
const bt='android-15/',sdk='android-35/android.jar',a=bt+'aapt2.exe';
const work=fs.mkdtempSync('work-');
run(a,'compile','--dir',src+'/res','-o','resources.zip');
run(a,'link','-I',sdk,'--manifest',src+'/AndroidManifest.xml','--java',work,'-o','app.apk','resources.zip');
run('javac','-encoding','UTF-8','--release','17','-cp',sdk+';classes.jar;collection.jar','-d',work,src+'/Main.java',work+'/net/gptxr/lantu/R.java');
run('jar','cf','app.jar','-C',work,'net');
run('java','-cp',bt+'lib/d8.jar','com.android.tools.r8.D8','--min-api','30','--lib',sdk,'--output',work,'app.jar','classes.jar','collection.jar');
for(const abi of fs.readdirSync('jni')){
 fs.mkdirSync(work+'/lib/'+abi,{recursive:true});
 fs.copyFileSync('jni/'+abi+'/libwg-go.so',work+'/lib/'+abi+'/libwg-go.so');
}
run('jar','uf','app.apk','-C',work,'classes.dex','-C',work,'lib');
run(bt+'zipalign.exe','-f','4','app.apk','aligned.apk');
if(!fs.existsSync('beta.p12')){
 if(process.env.CI)throw Error('Missing signing key');
 process.env.SIGN_PASS=crypto.randomBytes(32).toString('hex');
 fs.writeFileSync('beta.pass',process.env.SIGN_PASS,{flag:'wx'});
 run('keytool','-genkeypair','-alias','lantu','-storepass:env','SIGN_PASS','-keystore','beta.p12','-keyalg','RSA','-keysize','3072','-validity','10000','-dname','CN=Lantu Android Beta');
}
process.env.SIGN_PASS??=fs.readFileSync('beta.pass','utf8').trim();
const sign=(...args)=>run('java','-jar',bt+'lib/apksigner.jar',...args);
sign('sign','--ks','beta.p12','--ks-pass','env:SIGN_PASS','--v4-signing-enabled','false','--out','signed.apk','aligned.apk');
sign('verify','--verbose','signed.apk');
fs.copyFileSync('signed.apk',out);
