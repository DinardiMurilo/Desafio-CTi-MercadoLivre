import { defineConfig } from 'vite';
export default defineConfig({build:{outDir:'../src/meli_cti/web',emptyOutDir:true},server:{proxy:{'/api':'http://127.0.0.1:8000','/health':'http://127.0.0.1:8000'}}});
