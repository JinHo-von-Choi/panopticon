/** Chart.js는 차트 화면에 처음 들어갈 때 한 번만 불러온다. 경보 화면은 이 파일을 받지 않는다. */
let loading = null;

export function ensureChart() {
    if (window.Chart) return Promise.resolve(window.Chart);
    if (!loading) {
        loading = new Promise((resolve, reject) => {
            const script = document.createElement('script');
            script.src = '/js/vendor/chart.umd.min.js';
            script.onload = () => resolve(window.Chart);
            script.onerror = () => {
                loading = null;
                script.remove();
                reject(new Error('Chart.js unavailable'));
            };
            document.head.append(script);
        });
    }
    return loading;
}

/** 같은 캔버스에 같은 종류의 차트가 있으면 데이터만 바꿔 다시 그린다. 없으면 새로 만든다. */
export function drawChart(existing, ctx, config) {
    if (existing && existing.canvas === ctx.canvas && existing.config.type === config.type) {
        existing.data = config.data;
        existing.options = config.options;
        existing.update('none');
        return existing;
    }
    existing?.destroy();
    return new window.Chart(ctx, config);
}
