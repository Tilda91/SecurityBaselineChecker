Skoluppgift:
Projeketet handlar om ett fiktivt företag med en fiktiv CSV fil. 
Programmets syfte är att läsa och analysera csv filen och ut efter 3 olika regler generera en lista med varningar och upplysningar om något i diverse hostname innan uppfyller något av kraven i reglerna. 

REGLERNA: 
R1 -> Endpointskydd antivirus_enabled är false -> WARNING: endpointskydd saknas.
R2 -> Uppdateringar patch_age_days > 30 -> WARNING: uppdateringsstatus behöver granskas.
R3 -> Administratörer admin_accounts >= 4 -> REVIEW: antalet adminkonton ska granskas.

AI-stöd har använt för att ta fram kod i detta program

Har kört det i GIT bash med kommandot : $ python scripts/main.py
Då skrivs resultatet ut i terminalen och det sparas öven i output, resultatet i filen i output skrivs över efter varje körning. 

