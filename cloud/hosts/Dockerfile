# One simulated employee computer: work folders, a "removable drive" folder and the file sensor.
FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends inotify-tools zip && rm -rf /var/lib/apt/lists/* \
 && pip install --no-cache-dir httpx pyotp \
 && mkdir -p /home/work/Downloads /home/work/Documents /media/usb /hostlogs
COPY sensor.py worker.py /opt/pc/
CMD ["python", "-u", "/opt/pc/sensor.py"]
