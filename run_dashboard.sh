#!/bin/bash
# Launch the Web Recon Toolkit Dashboard

echo "🚀 Starting Web Recon Toolkit Dashboard..."
echo "================================================"

# Check if virtual environment exists
if [ ! -d "venv" ]; then
    echo "📦 Creating virtual environment..."
    python3 -m venv venv
fi

# Activate virtual environment
echo "🔧 Activating virtual environment..."
source venv/bin/activate

# Install/update dependencies
echo "📥 Installing dependencies..."
pip install -q --upgrade pip
pip install -q -r requirements.txt

# Create reports directory if it doesn't exist
mkdir -p reports

# Launch Streamlit
echo "🌐 Launching dashboard..."
echo "================================================"
echo ""
echo "Dashboard will open in your browser at:"
echo "👉 http://localhost:8501"
echo ""
echo "Press Ctrl+C to stop the dashboard"
echo ""

streamlit run dashboard.py
