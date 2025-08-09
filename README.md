# LogSniper

🔵 Herramienta para análisis de logs SSH (auth.log) en búsqueda de accesos sospechosos o ataques de fuerza bruta.

## Características

- Detección de intentos fallidos de acceso por IP.
- Alerta si una IP excede el umbral de intentos en una ventana de tiempo.
- Sugerencia de regla de firewall (UFW).
- Exportación de resultados a JSON.
- CLI con salida en colores.

## Uso

```bash
python logsniper.py --file /var/log/auth.log --json resultados.json
```

## Dependencias

```bash
pip install termcolor
```

## Ejemplo de salida

```
[!] ALERTA DETECTADA
IP: 192.168.1.100
Intentos recientes: 15
Último intento: 2025-08-09 21:34:10
Sugerencia de regla UFW: sudo ufw deny from 192.168.1.100
```
