const fs = require('node:fs');
const path = require('node:path');
const parser = require('@babel/parser');

const root = path.resolve(__dirname, '..');
const templatePath = path.join(root, 'templates', 'index.html');
const rootHtmlPath = path.join(root, 'index.html');

const template = fs.readFileSync(templatePath, 'utf8');
const rootHtml = fs.readFileSync(rootHtmlPath, 'utf8');

if (template !== rootHtml) {
    throw new Error('index.html is out of sync with templates/index.html. Sync the root copy after editing the Flask-served template.');
}

const babelScripts = [...template.matchAll(/<script\\b([^>]*)>([\\s\\S]*?)<\\/script>/gi)]
    .filter(([, attributes]) => /\\btype\\s*=\\s*["']text\\/babel["']/i.test(attributes));

if (babelScripts.length === 0) {
    throw new Error('No <script type="text/babel"> frontend script was found.');
}

for (const [index, match] of babelScripts.entries()) {
    const source = match[2];
    parser.parse(source, {
        sourceType: 'script',
        plugins: ['jsx'],
        errorRecovery: false,
    });
    process.stdout.write('Parsed React JSX block ' + (index + 1) + ' successfully.\\n');
}

process.stdout.write('Root HTML matches the Flask template. Frontend syntax check passed.\\n');
