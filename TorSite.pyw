import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from torsite.app import main

raise SystemExit(main())
