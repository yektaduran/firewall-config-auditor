"""Vendor-neutral data model.
Vendor config'lerini ortak bir veri modeline normalize ediyorum; 
böylece kontroller vendor'dan bağımsız, tek yerde, bir kez yazılıyor.
Both the Palo Alto and FortiGate parsers normalise their config into these
objects, so every check is written once and runs against any vendor.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum


class Severity(IntEnum):
    """
    Sıralı sıralama
    Ordered int possible others would be crashed, so findings can be compared and filtered with `>=`.
      findings.sort(key=lambda f: (-f.severity, f.check_id)) at that code (inside of the checks.py) most critical must be up
      f.severity >= threshold at that code (inside of the audit.py) if you declare "--min-severity high" you eleminate INFO/MEDIUM
      that must be ordered int
    """
    INFO = 0
    MEDIUM = 1
    HIGH = 2
    CRITICAL = 3

    @classmethod

    def from_name(cls, name: str) -> "Severity":   
        return cls[name.upper()]

    @property
    def label(self) -> str:
        return self.name.capitalize()
    
  # TR:
  # CLI'dan gelen "high" string'ini enum'a çeviriyor (Severity.from_name(args.min_severity))
  # label property'si de "Critical" gibi sunum metnini üretiyor
  # 4 seviyeyle sınırlı tuttum çünkü her kontrol bunlardan birine map oluyor; gereksiz granülerlik raporu gürültülü yapardı.
  
  # ENG:
  # It converts "high" string to enum which comes from CLI (Severity.from_name(args.min_severity))
  # It's label property produce a word as "Critical"
  # I limited on 4 level because every control is mapping this method, so I don't need unnecessary granular report


@dataclass
class Service:
    """A resolved service: a name plus (optionally) protocol and port range."""
    
    name: str
    protocol: str | None = None        # "tcp" / "udp" / "icmp"
    port_low: int | None = None
    port_high: int | None = None

    @property
    def is_any(self) -> bool:
        return self.name.lower() in {"any", "all", "application-default"}
    #TR:
    # Her servis için port bilgisi olmayabileceğinden port alanları None olabilir. 
    # FW005 geniş port aralığını (port_high - port_low > 1024) kontrol eder. 
    # is_any ise any/all/application-default durumlarını tek bir yerde yöneterek tekrar eden string kontrollerini önler.
    #ENG:
    # Every service can not include a port number sometimes this field cam be "None"
    # FW005 checks for a wide port range(port_high - port_low > 1024)
    # the is_any property handle  any/all/application-default cases in one place and prevent their repeated string comparison along the code


@dataclass
class Rule:
    """A single firewall policy rule, vendor-independent."""
    name: str
    action: str                        # normalised to "allow" or "deny"
    order: int = 0
    src_zones: list[str] = field(default_factory=list)
    dst_zones: list[str] = field(default_factory=list)
    src_addrs: list[str] = field(default_factory=list)
    dst_addrs: list[str] = field(default_factory=list)
    services: list[str] = field(default_factory=list)
    log_enabled: bool = True  # Default logging open
    disabled: bool = False    

    @property
    def is_permit(self) -> bool: # checkk policy rule allow or not
        return self.action == "allow" 
    
    #TR:
    # field(default_factory=list) neden? Çünkü *_zones: list[str] = [] yazsaydım mutable olup her yeni listeyi bir nesneye toplayacaktı
    # field(default_factory=list) her nesne için ayrı bir liste oluşturur ve paylaşılan (mutable) varsayılan liste sorununu önler.
 
    #ENG:
    # why are we used field(default_factory=list)?  list[str] = [] become mutable and collect all new object in the one empty list
    # but field(default_factory=list) produce new list for created every new object 


"""
  FIELDS                     TYPE           ID	         Severity	Check
  action/is_permit           str            FW001	     Critical	any source and any destination on a permit rule
  log enabled                bool           FW002	     High	    Permit rule with logging disabled
  src/dst zones              list[str]      FW003	     High	    Management/admin service reachable from an untrusted zone
  services                   list[str]      FW004	     High	    Insecure management protocols enabled (Telnet, HTTP, SNMPv1)
  services                   dict           FW005	     Medium	    Overly broad service/port range (e.g. 1-65535)
  order                      int            FW006	     Medium	    Shadowed or fully redundant rule
  disabled                   bool           FW007	     Medium	    Disabled rule left in the active policy
  address_objects            set            FW008	     Info	    Unused address / service objects		                        
"""
@dataclass
class Finding:
    """If problem, ready to be reported."""
    #TR:
    # Bir problemle karşılaşırsa, raporlayacak, iç detayını değil
 
    #ENG:
    # If face a problem, ready to be reported, not context, because report.py will creat

    check_id: str
    severity: Severity
    rule_name: str # not context, because report.py will be created
    message: str


@dataclass
class Policy:
    """The full parsed config: rules plus the objects they reference."""
    vendor: str = ""
    rules: list[Rule] = field(default_factory=list)
    address_objects: set[str] = field(default_factory=set)             # why set? because  you'll check only the adress in context or not? 
                                                                       # (FW008 unused-object control, using with name not in used_addr)
    service_objects: dict[str, Service] = field(default_factory=dict)  # why dict? 
                                                                       # because you'll look up the port according to related service (FW005-port resolution)
