await import(process.env.LINK_MODE === 'native' ? './native.mjs' : './ping.mjs');
