(function (global) {
    const THEME_KEY = 'mirage_theme_v1';

    function getCurrentTheme() {
        const attr = document.documentElement.getAttribute('data-theme');
        if (attr === 'light' || attr === 'dark') return attr;
        try {
            const saved = localStorage.getItem(THEME_KEY);
            if (saved === 'light' || saved === 'dark') return saved;
        } catch {}
        return 'dark';
    }

    function updateButtons(theme) {
        const isLight = theme === 'light';
        document.querySelectorAll('[data-theme-toggle]').forEach((btn) => {
            btn.classList.toggle('is-light', isLight);
            btn.setAttribute('aria-pressed', isLight ? 'true' : 'false');
            btn.setAttribute(
                'title',
                isLight ? 'Switch to Cyber Dark Mode' : 'Switch to Clean Light Mode'
            );
            const label = btn.querySelector('.theme-label');
            if (label) {
                label.textContent = isLight ? 'Light' : 'Dark';
            }
        });
    }

    function applyThemeState(theme) {
        const clean = theme === 'light' ? 'light' : 'dark';
        document.documentElement.setAttribute('data-theme', clean);
        try {
            localStorage.setItem(THEME_KEY, clean);
        } catch {}
        updateButtons(clean);
        window.dispatchEvent(new CustomEvent('mirage:themechange', { detail: { theme: clean } }));
    }

    function toggleTheme(event) {
        const current = getCurrentTheme();
        const next = current === 'dark' ? 'light' : 'dark';

        const trigger = event && event.currentTarget ? event.currentTarget : null;
        if (trigger) {
            trigger.classList.remove('theme-pulse');
            void trigger.offsetWidth;
            trigger.classList.add('theme-pulse');
            setTimeout(() => trigger.classList.remove('theme-pulse'), 620);
        }

        const reduceMotion =
            global.matchMedia && global.matchMedia('(prefers-reduced-motion: reduce)').matches;

        if (!document.startViewTransition || reduceMotion) {
            document.documentElement.classList.add('theme-transitioning');
            applyThemeState(next);
            setTimeout(() => document.documentElement.classList.remove('theme-transitioning'), 420);
            return;
        }

        let x = Math.round(global.innerWidth * 0.88);
        let y = 28;
        if (trigger && trigger.getBoundingClientRect) {
            const rect = trigger.getBoundingClientRect();
            if (rect.width > 0 && rect.height > 0) {
                x = Math.round(rect.left + rect.width / 2);
                y = Math.round(rect.top + rect.height / 2);
            }
        } else if (event && typeof event.clientX === 'number' && event.clientX > 0) {
            x = event.clientX;
            y = event.clientY;
        }

        const endRadius = Math.hypot(
            Math.max(x, global.innerWidth - x),
            Math.max(y, global.innerHeight - y)
        );

        document.documentElement.classList.add('vt-active');
        const transition = document.startViewTransition(() => {
            applyThemeState(next);
        });

        transition.ready
            .then(() => {
                document.documentElement.animate(
                    {
                        clipPath: [
                            `circle(0px at ${x}px ${y}px)`,
                            `circle(${endRadius}px at ${x}px ${y}px)`,
                        ],
                    },
                    {
                        duration: 540,
                        easing: 'cubic-bezier(0.22, 1, 0.36, 1)',
                        pseudoElement: '::view-transition-new(root)',
                    }
                );
            })
            .catch(() => {});

        transition.finished
            .finally(() => {
                document.documentElement.classList.remove('vt-active');
            });
    }

    document.addEventListener('DOMContentLoaded', () => {
        const theme = getCurrentTheme();
        applyThemeState(theme);
        document.querySelectorAll('[data-theme-toggle]').forEach((btn) => {
            btn.addEventListener('click', toggleTheme);
        });
    });

    global.MirageTheme = {
        getTheme: getCurrentTheme,
        setTheme: applyThemeState,
        toggleTheme,
    };
})(window);
